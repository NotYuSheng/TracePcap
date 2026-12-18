package com.tracepcap.analysis.service;

import java.util.Set;
import com.tracepcap.analysis.dto.AnalysisProgressResponse;
import com.tracepcap.analysis.dto.AnalysisSummaryResponse;
import com.tracepcap.analysis.dto.ConversationResponse;
import com.tracepcap.analysis.dto.ProtocolStatsResponse;
import com.tracepcap.analysis.entity.AnalysisResultEntity;
import com.tracepcap.analysis.entity.ConversationEntity;
import com.tracepcap.analysis.entity.HostClassificationEntity;
import com.tracepcap.analysis.entity.HostTtlWindowEntity;
import com.tracepcap.analysis.entity.PacketEntity;
import com.tracepcap.analysis.entity.IpMacObservationEntity;
import com.tracepcap.analysis.repository.AnalysisResultRepository;
import com.tracepcap.analysis.repository.ConversationRepository;
import com.tracepcap.analysis.repository.HostClassificationRepository;
import com.tracepcap.analysis.repository.IpMacObservationRepository;
import com.tracepcap.analysis.repository.PacketRepository;
import com.tracepcap.analysis.spi.ExtractionManifest;
import com.tracepcap.analysis.spi.FileExtractionStage;
import com.tracepcap.analysis.spi.HostClassifier;
import com.tracepcap.analysis.spi.PacketPartitions;
import com.tracepcap.analysis.spi.SignatureApplier;
import com.tracepcap.analysis.spi.ServiceLogRoles;
import com.tracepcap.analysis.spi.HostServiceLogExtractor;
import com.tracepcap.analysis.spi.HostServiceLogResult;
import com.tracepcap.analysis.spi.HostServiceSuspicion;
import com.tracepcap.common.event.AnalysisCompletedEvent;
import com.tracepcap.common.exception.ResourceNotFoundException;
import com.tracepcap.file.entity.FileEntity;
import com.tracepcap.file.repository.FileRepository;
import com.tracepcap.file.service.StorageService;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import java.io.File;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.*;
import java.util.Arrays;
import java.util.stream.Collectors;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Slf4j
@Service
@RequiredArgsConstructor
public class AnalysisService {

  private static final int PACKET_BATCH_SIZE = 1000;

  @Value("${tracepcap.overview.apps-limited:true}")
  private boolean overviewAppsLimited;

  @Value("${tracepcap.overview.apps-max:100}")
  private int overviewAppsMax;

  // Global Suricata kill-switch (SURICATA_ENABLED). When false, Suricata is skipped for every file
  // regardless of the per-file enableSuricata flag. Suricata dominates per-file analysis cost, so
  // this is the single biggest throughput lever. See application.yml.
  // Flush interval: how many conversations to process before flushing the JPA session.
  // Keeps the Hibernate first-level cache from accumulating unbounded saved entities.
  private static final int JPA_FLUSH_INTERVAL = 50;

  // ---- Live progress stage plan -------------------------------------------------------------
  // One step per pipeline stage that will actually run for a file. The weights are relative shares
  // of total wall-clock time (roughly the same reasoning as FileMapper's ETA coefficients) so the
  // progress bar advances in realistic proportions rather than in equal jumps. Suricata dominates,
  // so the Extract stage's weight scales with the enabled analysers. Skipped stages are omitted
  // entirely, which also drives totalStages ("Stage 6 of 6").
  private record StageStep(String label, int weight) {}

  /** Builds the ordered list of stages that will run for {@code file}, given its enabled options. */
  /**
   * Relative stage weights for the progress bar (#758).
   *
   * <p>The previous numbers were a reasonable guess that did not survive measurement: they put
   * "Detecting applications & threats" at 35% of the job when it was 95%, so the bar sat at 23%
   * for the whole of a 46-second analysis and then swept to 100% in under two seconds. A bar that
   * is motionless for most of a job teaches people to ignore it, and an operator who cannot tell
   * "working" from "hung" kills a job that was fine.
   *
   * <p>These are measured shares from real runs rather than estimates. Two profiles, because one
   * vector cannot describe both: Suricata's detection engine costs ~45 s to build and ~0.3 s to
   * use, so the first capture after a restart has a completely different shape from every capture
   * after it (#569). {@link SuricataEngine#isWarm()} says which one we are in.
   *
   * <p>Still approximate for a different reason: parsing and the database writes scale with the
   * capture while the rest does not, so these shares are right for a mid-sized capture and drift
   * at the extremes. Re-weighting from the packet count once parsing has finished is the next step
   * and is deliberately not attempted here.
   */
  private List<StageStep> buildStagePlan(FileEntity file) {
    boolean extraction = file.isEnableFileExtraction();
    // The per-file flag, not the effective state: the kill-switch is the extractor's business.
    // Only the weighting depends on this, so being wrong costs a slightly misshapen bar.
    boolean suricata = file.isEnableSuricata();
    boolean coldEngine = suricata && !suricataEngine.isWarm();

    // Parsing now streams every conversation stub and packet to the database as it goes (#779)
    // instead of stage 6 inserting them afterwards, so the weight that stage used to carry for
    // packet writes belongs here instead. Stage 6 is left with only per-conversation UPDATEs, which
    // is cheap enough that its old weight would now overstate it. These numbers are an estimate of
    // the shift, not a re-measurement — re-run scripts/calibrate_analysis_eta.py once this has run
    // against a real large capture, the same follow-up the streaming design itself called for.
    List<StageStep> plan = new ArrayList<>();
    plan.add(new StageStep("Downloading capture", 3));
    // The analysers' tool runs (Suricata, nDPI, tshark) come before parsing since #409. They need
    // only the file, and running them first keeps them outside the DB transaction.
    // The one stage whose cost is not about this capture at all: on a cold engine it is the
    // ruleset build, which dwarfs everything else and is paid once per process.
    // Labelled for what it is on a cold engine. The bar cannot move inside a stage, so this one
    // stands still for ~45s however it is weighted; naming the wait as one-time setup is the
    // difference between "hung" and "working on something known to be slow".
    plan.add(
        coldEngine
            ? new StageStep("Building threat-detection ruleset (first run)", 90)
            : new StageStep("Detecting applications & threats", 21));
    plan.add(new StageStep("Parsing packets", coldEngine ? 3 : 24));
    plan.add(new StageStep("Classifying hosts & geo-locating", coldEngine ? 2 : 30));
    plan.add(new StageStep("Saving analysis summary", 1));
    plan.add(new StageStep("Finalizing conversations", 1));
    if (extraction) {
      plan.add(new StageStep("Extracting transferred files", coldEngine ? 1 : 22));
    }
    return plan;
  }


  /**
   * Publishes progress for the stage at {@code index} (0-based). {@code percent} is the weighted
   * fraction of work completed <em>before</em> this stage begins, so the bar reflects finished work
   * only — it never claims interior progress on an opaque external stage.
   */
  private void reportStage(UUID fileId, List<StageStep> plan, int index) {
    // Defensive: indices are hardcoded at the call sites against buildStagePlan. A mismatch (e.g. a
    // stage added/removed without updating both) should degrade to no progress, not crash analysis.
    if (index < 0 || index >= plan.size()) {
      log.warn("reportStage: index {} out of range for plan of size {}", index, plan.size());
      return;
    }
    int totalWeight = plan.stream().mapToInt(StageStep::weight).sum();
    int doneWeight = 0;
    for (int i = 0; i < index; i++) doneWeight += plan.get(i).weight();
    int percent = totalWeight > 0 ? (int) Math.round(doneWeight * 100.0 / totalWeight) : 0;
    analysisProgressService.update(
        fileId,
        new AnalysisProgressResponse(index + 1, plan.size(), plan.get(index).label(), percent));
  }

  @PersistenceContext private EntityManager entityManager;

  private final AnalysisResultRepository analysisResultRepository;
  private final ConversationRepository conversationRepository;
  private final PacketRepository packetRepository;
  private final PacketPartitions packetPartitions;
  private final HostClassificationRepository hostClassificationRepository;
  private final IpMacObservationRepository ipMacObservationRepository;
  private final FileRepository fileRepository;
  private final StorageService storageService;
  private final PcapParserService pcapParserService;
  // No extractor fields: the runner discovers every Extractor. Adding one touches nothing here.
  private final ExtractorRunner extractorRunner;
  private final SignatureApplier signatureApplier;
  private final HostClassifier hostClassifier;
  private final HostnameResolverService hostnameResolverService;
  private final List<HostServiceLogExtractor> hostServiceLogExtractors;
  private final GeoIpService geoIpService;
  private final FileExtractionStage fileExtractionStage;
  private final AnalysisRecordService analysisRecordService;
  private final AnalysisProgressService analysisProgressService;

  /** This instance, recorded on the extraction it runs (#1391); absent in tests. */
  private com.tracepcap.common.db.InstanceRegistry instances;

  @org.springframework.beans.factory.annotation.Autowired(required = false)
  void setInstances(com.tracepcap.common.db.InstanceRegistry instances) {
    this.instances = instances;
  }
  private final ExtractionRunService extractionRunService;
  private final HostnameAdjudicator hostnameAdjudicator;
  private final LinkAnnouncementResolverService linkAnnouncementResolverService;
  private final LinkAnnouncementWriter linkAnnouncementWriter;
  private final OsFingerprintResolverService osFingerprintResolverService;
  private final OsFingerprintStore osFingerprintStore;
  private final ServiceAnnouncementResolverService serviceAnnouncementResolverService;
  private final ServiceAnnouncementStore serviceAnnouncementStore;
  private final CredentialResolverService credentialResolverService;
  private final HashResolverService hashResolverService;
  private final CredentialStore credentialStore;
  private final com.tracepcap.common.net.LocalityPolicy localityPolicy;
  private final org.springframework.context.ApplicationEventPublisher eventPublisher;
  private final HostnameClaimWriter hostnameClaimWriter;
  private final SuricataEngine suricataEngine;
  private final WindowsIdentityResolverService windowsIdentityResolverService;
  private final FailoverAddressResolverService failoverAddressResolverService;
  private final DhcpLeaseResolverService dhcpLeaseResolverService;
  private final HostOccupancyService hostOccupancyService;
  private final OccupancyClassificationService occupancyClassificationService;
  private final com.tracepcap.analysis.repository.HostTtlWindowRepository hostTtlWindowRepository;
  private final WindowsLogonWriter windowsLogonWriter;
  private final IdsAlertWriter idsAlertWriter;
  private final com.tracepcap.analysis.spi.WindowsLogonLookup windowsLogonLookup;
  private final org.springframework.transaction.PlatformTransactionManager transactionManager;

  /** The pipeline's one write transaction (see analyzeFile). Package-private for the boundary test. */
  org.springframework.transaction.support.TransactionTemplate pipelineTx() {
    return new org.springframework.transaction.support.TransactionTemplate(transactionManager);
  }

  /**
   * A transaction of its own, beside the pipeline's, for an optional write (#1388). Inside the
   * pipeline's transaction a failed statement aborts it (Postgres) and marks it rollback-only (JPA),
   * and the stage's catch can't undo either: the commit then throws and the whole analysis is lost.
   * Only for tables keyed by the file alone, whose rows nothing in the pipeline writes first: they
   * can't wait on the pipeline's uncommitted rows. Their readers later in the pipeline see them
   * committed. If the analysis then fails, their rows stay with the FAILED file (as the hostname
   * claims' always have) and go when it's deleted; a re-analysis is a new file. Package-private
   * for the boundary test.
   */
  org.springframework.transaction.support.TransactionTemplate optionalWriteTx() {
    var tx = new org.springframework.transaction.support.TransactionTemplate(transactionManager);
    tx.setPropagationBehavior(org.springframework.transaction.TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    return tx;
  }

  /**
   * Runs the capture through the pipeline (#512 slice 7).
   *
   * <p>This was one 290-line method with the stages marked by comments, which meant the stage
   * boundaries were a claim rather than a fact: anything could read anything, and "which stage
   * writes this?" was answered by scrolling. Each stage is now a method taking an explicit {@link
   * Run}, so what a stage consumes and produces is in its signature.
   *
   * <p>What stays here is what genuinely belongs to the whole job: the guard against re-analysis,
   * the temp file's lifetime, and the failure path — which has to mark the record FAILED in its own
   * committed transaction, since the one being rolled back cannot record why it failed.
   *
   * <p><b>Not {@code @Transactional}, on purpose (#409).</b> Downloading the capture and the
   * analysers' tool runs ({@link ExtractorRunner#prepareAll}) need only the file, and they are about
   * 90% of the wall-clock time. They run first, with no transaction open. Everything that writes,
   * from the streaming parse through completion, then runs in one {@link #pipelineTx} transaction.
   * So a failure still rolls back every partial row, exactly as before, but a connection is held
   * for seconds instead of the whole job. {@code AnalysisTransactionBoundaryTest} pins both halves.
   */
  public void analyzeFile(UUID fileId) {
    log.info("Starting analysis for file: {}", fileId);

    FileEntity file =
        fileRepository
            .findById(fileId)
            .orElseThrow(() -> new ResourceNotFoundException("File not found: " + fileId));

    // Check if already analyzed or currently in progress
    if (analysisResultRepository.existsByFileId(fileId)) {
      log.info("File {} already analyzed or in progress, skipping", fileId);
      return;
    }

    // Create the IN_PROGRESS record immediately in a separate committed transaction so the
    // frontend can see that analysis has started rather than waiting for the entire job to finish.
    AnalysisResultEntity analysis = analysisRecordService.createInProgress(file);

    // Live progress plan: which stages will run for this file, and their relative weights.
    List<StageStep> plan = buildStagePlan(file);

    try {
      long analysisStart = System.currentTimeMillis();
      Run run = new Run(fileId, file, plan, analysis);

      File tempFile = File.createTempFile("pcap-", ".pcap");
      run.pcap = tempFile;
      try {
        // No transaction open: file-only work.
        downloadCapture(run);
        prepareExtractors(run);

        // One transaction for every write. The batch flush in the streaming parse
        // (EntityManager.flush) throws without one.
        pipelineTx()
            .executeWithoutResult(
                status -> {
                  // Re-read inside the transaction so completeFile updates a managed entity. The
                  // copy loaded above is detached by now.
                  run.file =
                      fileRepository
                          .findById(fileId)
                          .orElseThrow(() -> new ResourceNotFoundException("File not found: " + fileId));
                  parseCapture(run);
                  runExtractors(run);
                  enrichAndClassify(run);
                  persistAnalysisResult(run);
                  persistConversationsAndPackets(run);
                  // Each device that held a reused address, classified from its own traffic (#918
                  // slice 2). After stage 6, because it reads the finished conversation rows.
                  occupancyClassificationService.classifyFile(run.fileId);
                  completeFile(run);
                });
        // The analysis is complete and committed; the Files tab reports extraction itself.
        analysisProgressService.clear(fileId);
        // Optional stages, after the commit (#1372). Inside the transaction, a failed query in
        // one marked it rollback-only, and the stage's catch couldn't undo that: the whole
        // analysis was lost to an optional step. Nothing here may fail the committed analysis.
        afterCommit(run);

        log.info(
            "[{}] Analysis complete: total {}ms",
            fileId,
            System.currentTimeMillis() - analysisStart);

      } finally {
        tempFile.delete();
        // Stop tracking live progress: on success the poller flips to the 200 summary; on failure
        // it flips to 500. Either way the in-memory entry is no longer needed.
        analysisProgressService.clear(fileId);
      }

    } catch (Exception e) {
      log.error("Error analyzing file {}: {}", fileId, e.getMessage(), e);

      // Clear progress on every failure path, including ones that never reached the inner finally
      // (e.g. createTempFile throwing after the first reportStage). Idempotent — safe if already done.
      analysisProgressService.clear(fileId);

      // Mark analysis and file as FAILED in a separate committed transaction so the status persists
      // even though the outer transaction is being rolled back.
      try {
        analysisRecordService.markFailed(analysis.getId(), fileId, e.getMessage());
      } catch (Exception markEx) {
        log.error(
            "Failed to mark analysis {} as FAILED: {}", analysis.getId(), markEx.getMessage());
      }

      throw new RuntimeException("Failed to analyze file", e);
    }
  }

  /**
   * State handed from one stage to the next.
   *
   * <p>Mutable and package-private on purpose: the stages genuinely form a chain, and pretending
   * otherwise by threading a growing tuple of return values would obscure that. Fields are written
   * by exactly one stage and read by later ones, which is the property worth having — and one that
   * was not checkable at all while everything was a local variable in a single method.
   */
  private static final class Run {
    final UUID fileId;
    /** Detached copy before the pipeline transaction; re-read inside it. */
    FileEntity file;
    final List<StageStep> plan;
    final AnalysisResultEntity analysis;

    /** Stage 1 writes; stages 2, 3, 4 and 7 read. Deleted by the caller's finally. */
    File pcap;

    /** The analysers' tool output, from before the transaction; applied in stage 3. */
    ExtractorRunner.PreparedExtractions prepared = ExtractorRunner.PreparedExtractions.NONE;

    /** Hostname claims and Windows logins: file-only tshark passes, run before the transaction. */
    List<HostnameResolverService.Claim> hostnameClaims = List.of();
    List<WindowsIdentityResolverService.Logon> logons = List.of();
    Map<String, FailoverAddressResolverService.VirtualAddress> failoverAddresses = Map.of();
    List<DhcpLeaseResolverService.Lease> dhcpLeases = List.of();
    List<DhcpLeaseResolverService.Unanswered> dhcpUnanswered = List.of();
    List<DhcpLeaseResolverService.Advert> routerAdverts = List.of();
    /** Network devices naming themselves over LLDP/CDP (#1459). */
    List<LinkAnnouncementResolverService.Announcement> linkAnnouncements = List.of();
    /** Each host's passive OS guess from its TCP handshakes (#1487). */
    List<OsFingerprintResolverService.Guess> osGuesses = List.of();
    /** What devices announce over mDNS, SSDP and WS-Discovery (#1458, #343, #1460). */
    List<ServiceAnnouncementResolverService.Announcement> serviceAnnouncements = List.of();
    List<CredentialResolverService.Credential> credentials = List.of();
    List<HashResolverService.Hash> hashes = List.of();

    /** Stage 2 writes; every later stage reads. */
    PcapParserService.PcapAnalysisResult parseResult;

    /** Stage 6 writes; stage 7 reads. */
    List<UUID> savedConversationIds = List.of();

    Run(UUID fileId, FileEntity file, List<StageStep> plan, AnalysisResultEntity analysis) {
      this.fileId = fileId;
      this.file = file;
      this.plan = plan;
      this.analysis = analysis;
    }
  }

  // ── Stage 1: download ───────────────────────────────────────────────────────

  private void downloadCapture(Run run) {
    reportStage(run.fileId, run.plan, 0);
    long t = System.currentTimeMillis();
    storageService.downloadFileToLocal(run.file.getMinioPath(), run.pcap);
    log.info("[{}] [1/7] Download: {}ms", run.fileId, System.currentTimeMillis() - t);
  }

  // ── Stage 2: parse ──────────────────────────────────────────────────────────

  private void parseCapture(Run run) {
    reportStage(run.fileId, run.plan, 2);
    long t = System.currentTimeMillis();

    // `packets` is LIST-partitioned on file_id (#394) and has no default partition, so the
    // partition must exist before the streaming sink's first insert — parsing writes packets as it
    // goes now, not stage 6, so this moved up from there.
    packetPartitions.ensurePartition(run.fileId);

    StreamingConversationSink sink =
        new StreamingConversationSink(run.file, conversationRepository, packetRepository, entityManager);
    run.parseResult = pcapParserService.analyzePcapFile(run.pcap, sink);
    log.info(
        "[{}] [2/7] PCAP parse + stream: {}ms  ({} packets, {} conversations, {} DB flushes)",
        run.fileId,
        System.currentTimeMillis() - t,
        run.parseResult.getPacketCount(),
        run.parseResult.getConversations().size(),
        sink.flushCount);
  }

  /**
   * Streams conversation stubs and packets to the database as {@link PcapParserService} parses,
   * instead of the parser accumulating the whole capture and handing it back in one object (#779).
   *
   * <p>Every new conversation is inserted the instant it is first seen — {@link
   * #conversationStarted} — and its id handed back so its packets can be attributed to it. Packets
   * are buffered up to {@link #PACKET_BATCH_SIZE} <em>across all conversations</em>, not per
   * conversation — a single conversation with millions of packets must not itself become the
   * unbounded buffer this class exists to avoid — then flushed and the persistence context cleared,
   * which is what actually releases the managed entities' heap: {@code saveAll} alone leaves them
   * live in the first-level cache for the rest of the (single, whole-pipeline) transaction.
   *
   * <p>Runs inside {@code analyzeFile}'s transaction, not a transaction of its own: a parse failure
   * partway through must roll back everything already streamed, the same all-or-nothing guarantee
   * the old accumulate-then-insert stage 6 gave for free. Streaming trades that "for free" for
   * "still true, but now because nothing here opens its own transaction" — worth stating plainly
   * given a silently-dropped {@code @Transactional} elsewhere in this codebase once cost a day to
   * track down.
   */
  private static final class StreamingConversationSink implements PcapParserService.ParseSink {
    private final FileEntity file;
    private final ConversationRepository conversationRepository;
    private final PacketRepository packetRepository;
    private final EntityManager entityManager;
    private final List<PacketEntity> buffer = new ArrayList<>(PACKET_BATCH_SIZE);
    private int flushCount = 0;

    StreamingConversationSink(
        FileEntity file,
        ConversationRepository conversationRepository,
        PacketRepository packetRepository,
        EntityManager entityManager) {
      this.file = file;
      this.conversationRepository = conversationRepository;
      this.packetRepository = packetRepository;
      this.entityManager = entityManager;
    }

    @Override
    public UUID conversationStarted(PcapParserService.ConversationStub stub) {
      ConversationEntity conversation =
          ConversationEntity.builder()
              .file(file)
              .srcIp(stub.srcIp())
              .srcPort(stub.srcPort())
              .dstIp(stub.dstIp())
              .dstPort(stub.dstPort())
              .protocol(stub.protocol())
              .startTime(stub.startTime())
              .endTime(stub.startTime())
              .packetCount(0L)
              .totalBytes(0L)
              .build();
      return conversationRepository.save(conversation).getId();
    }

    @Override
    public void packetParsed(UUID conversationId, PcapParserService.PacketInfo pkt) {
      buffer.add(
          PacketEntity.builder()
              .file(file)
              .conversation(entityManager.getReference(ConversationEntity.class, conversationId))
              .packetNumber(pkt.getPacketNumber())
              .timestamp(pkt.getTimestamp())
              .srcIp(pkt.getSrcIp())
              .srcPort(pkt.getSrcPort())
              .dstIp(pkt.getDstIp())
              .dstPort(pkt.getDstPort())
              .protocol(pkt.getProtocol())
              .packetSize(pkt.getPacketSize())
              .info(pkt.getInfo())
              .payload(pkt.getPayload())
              .detectedFileType(pkt.getDetectedFileType())
              .build());
      if (buffer.size() >= PACKET_BATCH_SIZE) flush();
    }

    @Override
    public void finish() {
      flush();
    }

    private void flush() {
      if (buffer.isEmpty()) return;
      packetRepository.saveAll(buffer);
      buffer.clear();
      flushCount++;
      // The clear is the point of this method, not the save: saveAll alone leaves every entity
      // managed (and therefore resident) for the rest of the transaction. flush()+clear() forces
      // the pending inserts to the database and detaches them, so this batch's heap is reclaimable
      // before the next one is even built.
      entityManager.flush();
      entityManager.clear();
    }
  }

  // ── Stage 3: extract ────────────────────────────────────────────────────────

  /**
   * Every {@code Extractor} on the classpath, in turn.
   *
   * <p>This block used to name each extractor, hold its enable flag, and record its manifest row by
   * hand; adding one meant editing this method. It now names none of them: the runner discovers
   * every Extractor, each decides for itself whether it applies to this capture, and the manifest
   * row is automatic (#512).
   */
  private void runExtractors(Run run) {
    // No reportStage: the visible "Detecting applications & threats" step was prepareExtractors.
    // This is the apply half, which takes milliseconds.
    long t = System.currentTimeMillis();
    extractorRunner.runAll(run.file, run.pcap, run.parseResult.getConversations(), run.prepared);
    log.info("[{}] [3/7] Extract (apply): {}ms", run.fileId, System.currentTimeMillis() - t);
  }

  /** Every address on either end of a conversation: the capture's hosts. */
  private static java.util.Set<String> hostAddresses(List<PcapParserService.ConversationInfo> conversations) {
    java.util.Set<String> out = new java.util.HashSet<>();
    for (PcapParserService.ConversationInfo c : conversations) {
      if (c.getSrcIp() != null) out.add(c.getSrcIp());
      if (c.getDstIp() != null) out.add(c.getDstIp());
    }
    return out;
  }

  /** Runs the analysers' tools on the file, before the pipeline transaction opens (#409). */
  private void prepareExtractors(Run run) {
    reportStage(run.fileId, run.plan, 1);
    long t = System.currentTimeMillis();
    run.prepared = extractorRunner.prepareAll(run.file, run.pcap);
    // The hostname and Windows-login passes read only the file too (#812 item 3), so they run here,
    // with no DB connection held, rather than inside stage 4's transaction. Sequential on purpose:
    // each tshark pass peaks around 170 MB, and running them alongside Suricata would raise the
    // container's peak native memory, which the memory budget assumes is one tool at a time.
    // Both resolvers never throw.
    run.hostnameClaims = hostnameResolverService.resolve(run.pcap);
    run.logons = windowsIdentityResolverService.resolveLogons(run.pcap);
    // Router failover virtual addresses (VRRP/HSRP, #918): a small filtered pass. Never throws.
    run.failoverAddresses = failoverAddressResolverService.resolve(run.pcap);
    // Switches, access points and phones naming themselves over LLDP/CDP (#1459). Never throws.
    run.linkAnnouncements = linkAnnouncementResolverService.resolve(run.pcap);
    // Each host's OS from its TCP SYNs and SYN-ACKs, p0f-style (#1487). Never throws.
    run.osGuesses = osFingerprintResolverService.resolve(run.pcap);
    // Devices announcing what they are over mDNS, SSDP and WS-Discovery. Never throws.
    run.serviceAnnouncements = serviceAnnouncementResolverService.resolve(run.pcap);
    // Logins sent in the clear (HTTP Basic, FTP, POP3, IMAP, SMTP), and whether they worked (#1528). Never throws.
    run.credentials = credentialResolverService.resolve(run.pcap); // null: the pass failed
    // Password hashes on the wire (NTLM), as hashcat lines (#1528). Never throws; null on failure.
    run.hashes = hashResolverService.resolve(run.pcap);
    // DHCP leases (#918 item 3): which client MAC held which address when. Never throws.
    // The same pass finds the clients that asked and were never answered, and IPv6's networks:
    // DHCPv6 leases and router advertisements (#1357).
    DhcpLeaseResolverService.Resolution dhcp = dhcpLeaseResolverService.resolveAll(run.pcap);
    run.dhcpLeases = dhcp.leases();
    run.dhcpUnanswered = dhcp.unanswered();
    run.routerAdverts = dhcp.adverts();
    log.info(
        "[{}] [3/7] Extract (tool runs, no transaction): {}ms",
        run.fileId,
        System.currentTimeMillis() - t);
  }

  // ── Stage 4: signatures, classification, geo-IP ─────────────────────────────

  private void enrichAndClassify(Run run) {
    reportStage(run.fileId, run.plan, 3);
    long t = System.currentTimeMillis();
    UUID fileId = run.fileId;

    Map<String, List<com.tracepcap.analysis.spi.ClassificationHint>> ruleHints =
        signatureApplier.applySignatures(fileId, run.parseResult.getConversations());

    // resolve() degrades gracefully and never throws. Claims are persisted conflict-preserving
    // (#512 slice 4); the adjudicator picks display winners with the same semantics the
    // resolver used to apply at write time, so downstream behaviour is unchanged.
    // Plus the names servers are reached by, from the conversations (#511): weakest, so they only
    // name a server nothing else did.
    List<HostnameResolverService.Claim> hostnameClaims = new ArrayList<>(run.hostnameClaims);
    hostnameClaims.addAll(HostnameResolverService.fromConversations(run.parseResult.getConversations()));
    // Network devices' configured names, placed on the hosts they are (#1459).
    List<LinkAnnouncementResolverService.Placed> announced =
        LinkAnnouncementResolverService.place(
            run.linkAnnouncements, hostAddresses(run.parseResult.getConversations()),
            run.parseResult.getHostMacs(), localityPolicy.currentRules());
    hostnameClaims.addAll(LinkAnnouncementResolverService.hostnameClaims(announced));
    try {
      serviceAnnouncementStore.replaceForFile(fileId, run.serviceAnnouncements);
    } catch (Exception e) {
      log.warn("Failed to persist {} service announcement(s) for file {}: {}", run.serviceAnnouncements.size(), fileId, e.getMessage());
    }
    // Each kind on its own: a pass that failed (null) keeps what an earlier analysis stored, and
    // doesn't block the other kind (#1528).
    if (run.credentials == null) {
      log.warn("Credential pass failed for file {}; keeping any stored cleartext credentials", fileId);
    } else {
      try {
        credentialStore.replaceCleartext(fileId, run.credentials);
      } catch (Exception e) {
        log.warn("Failed to persist {} credential(s) for file {}: {}", run.credentials.size(), fileId, e.getMessage());
      }
    }
    if (run.hashes == null) {
      log.warn("Hash pass failed for file {}; keeping any stored hashes", fileId);
    } else {
      try {
        credentialStore.replaceHashes(fileId, run.hashes);
      } catch (Exception e) {
        log.warn("Failed to persist {} hash(es) for file {}: {}", run.hashes.size(), fileId, e.getMessage());
      }
    }
    try {
      osFingerprintStore.replaceForFile(fileId, run.osGuesses);
    } catch (Exception e) {
      log.warn("Failed to persist {} OS fingerprint(s) for file {}: {}", run.osGuesses.size(), fileId, e.getMessage());
    }
    try {
      linkAnnouncementWriter.replaceForFile(fileId, announced);
    } catch (Exception e) {
      log.warn("Failed to persist {} LLDP/CDP announcement(s) for file {}: {}", announced.size(), fileId, e.getMessage());
    }
    try {
      hostnameClaimWriter.replaceForFile(fileId, hostnameClaims);
    } catch (Exception e) {
      // Best-effort: the writer's REQUIRES_NEW tx rolled back alone; analysis continues.
      log.warn(
          "Failed to persist {} hostname claim(s) for file {}: {}",
          hostnameClaims.size(),
          fileId,
          e.getMessage());
    }

    // Windows sign-in identity (#809): who is logged into each host, from Kerberos AS-REQ / LDAP.
    // Same best-effort discipline as hostname claims — resolve() never throws. Grouped by IP and
    // handed to the classifier, where WindowsDomainAuthSignal votes it toward LAPTOP_DESKTOP and the
    // primary principal is recorded as the host's signed-in-user attribute (no separate table).
    Map<String, List<WindowsIdentityResolverService.Claim>> windowsIdentityClaimsByIp =
        new LinkedHashMap<>();
    // Every login with its time (#812), kept for the host timeline; the claims below are the same
    // deduplicated classification view as before.
    List<WindowsIdentityResolverService.Logon> logons = run.logons;
    try {
      windowsLogonWriter.replaceForFile(fileId, logons);
    } catch (Exception e) {
      log.warn("Failed to persist {} Windows login(s) for file {}: {}", logons.size(), fileId, e.getMessage());
    }
    for (WindowsIdentityResolverService.Claim claim : WindowsIdentityResolverService.toClaims(logons)) {
      windowsIdentityClaimsByIp.computeIfAbsent(claim.ip(), k -> new ArrayList<>()).add(claim);
    }

    Map<String, HostnameResolverService.ResolvedHostname> hostnames =
        hostnameAdjudicator.adjudicate(hostnameClaims);

    // Per-host service activity logs (DNS today; web servers etc. later). Each extractor runs
    // one tshark pass, persists its own rows, and reports which hosts serve its role + any
    // suspicious ones. Runs before classification so a host's roles can drive its device type
    // (e.g. a DNS responder → DNS_SERVER). Adding a role needs no change here.
    ServiceLogOutcome serviceLogs = runServiceLogExtractors(run.file, run.pcap);

    Map<String, HostClassifier.Board> boards = new HashMap<>();
    List<HostClassificationEntity> hostClassifications =
        hostClassifier.classify(
            new HostClassifier.ClassificationRequest(
                run.file,
                run.parseResult.getConversations(),
                run.parseResult.getHostTtls(),
                run.parseResult.getHostMacs(),
                ruleHints,
                hostnames,
                serviceLogs.rolesByIp(),
                windowsIdentityClaimsByIp,
                boards,
                votes(LinkAnnouncementResolverService.deviceVotes(announced),
                    OsFingerprintResolverService.deviceVotes(run.osGuesses),
                    ServiceAnnouncementResolverService.deviceVotes(run.serviceAnnouncements))));
    // Each host's whole score board and rule votes, so a rule change can be re-scored (#925).
    for (HostClassificationEntity h : hostClassifications) {
      HostClassifier.Board board = boards.get(h.getIp());
      if (board != null) RuleVoteRescoreService.applyBoard(h, board);
    }
    applyServiceLogSuspicions(hostClassifications, serviceLogs.suspicions());
    applyWindowsSignIn(
        hostClassifications, windowsIdentityClaimsByIp,
        WindowsIdentityResolverService.fullNamesByIp(run.logons));
    try {
      optionalWriteTx().executeWithoutResult(s -> persistIpMacObservations(
          run.file, run.parseResult.getHostMacObservations(), run.parseResult.getArpClaimWindows()));
    } catch (Exception e) {
      // Quiet, low-false-positive supplementary signal — never fail the whole analysis for it.
      log.warn("Failed to persist IP/MAC observations for file {}: {}", fileId, e.getMessage());
    }
    try {
      optionalWriteTx().executeWithoutResult(s -> persistTtlWindows(fileId, run.parseResult.getHostTtlWindows()));
    } catch (Exception e) {
      log.warn("Failed to persist TTL windows for file {}: {}", fileId, e.getMessage());
    }
    // Which device held each address when (#918 item 3), from the ARP claims above and the DHCP
    // leases, plus any split/merge decisions (a re-analysis version inherits them).
    // Each in a transaction of its own (#1388). The leases and adverts first, committed on their
    // own: the capture's networks are read from them, so a failed recompute mustn't take them with
    // it. Then recompute, which reads them and the IP/MAC observations above, committed by then.
    Map<String, Integer> occupancyCounts = Map.of();
    Map<String, List<String>> severalNetworks = Map.of();
    try {
      optionalWriteTx().executeWithoutResult(s -> {
        hostOccupancyService.saveLeases(fileId, run.dhcpLeases);
        hostOccupancyService.saveUnanswered(fileId, run.dhcpUnanswered);
        hostOccupancyService.saveAdverts(fileId, run.routerAdverts);
      });
    } catch (Exception e) {
      log.warn("Failed to save DHCP leases and router adverts for file {}: {}", fileId, e.getMessage());
    }
    try {
      record Occupancy(Map<String, Integer> counts, Map<String, List<String>> severalNetworks) {}
      Occupancy o =
          optionalWriteTx()
              .execute(
                  s -> new Occupancy(
                      hostOccupancyService.recompute(fileId, run.failoverAddresses.keySet()),
                      hostOccupancyService.severalNetworks(fileId)));
      occupancyCounts = o.counts();
      severalNetworks = o.severalNetworks();
    } catch (Exception e) {
      log.warn("Failed to compute host occupancies for file {}: {}", fileId, e.getMessage());
    }
    HostIdentityChecks.apply(
        hostClassifications,
        run.parseResult.getHostTtlObservations(),
        hostnameClaims,
        run.failoverAddresses,
        run.parseResult.getHostMacObservations(),
        occupancyCounts.keySet(),
        severalNetworks);
    hostClassificationRepository.saveAll(hostClassifications);
    // Written now and never read back as entities: let them go. Each carries three JSON maps, and
    // the session holds a snapshot of every managed row until the analysis commits; a 200k-host
    // scan held a gigabyte of them and ran the analysis out of heap.
    entityManager.flush();
    hostClassifications.forEach(entityManager::detach);

    log.info(
        "[{}] [4/7] Signatures + classification: {}ms",
        fileId,
        System.currentTimeMillis() - t);
  }

  /**
   * Looks up every address's location now, so the first view doesn't (#1374). Optional, and after
   * the analysis committed (#1372): the cache writes in transactions of its own.
   */
  private void warmGeoCache(Run run) {
    long t = System.currentTimeMillis();
    try {
      Set<String> allIps =
          run.parseResult.getConversations().stream()
              .flatMap(c -> java.util.stream.Stream.of(c.getSrcIp(), c.getDstIp()))
              .collect(Collectors.toSet());
      geoIpService.warm(allIps);
      log.info("[{}] Geo-IP pre-warm: {}ms", run.fileId, System.currentTimeMillis() - t);
    } catch (Exception e) {
      log.warn("[{}] Geo enrichment pre-warm failed: {}", run.fileId, e.getMessage());
    }
  }

  // ── Stage 5: persist the analysis result ────────────────────────────────────

  private void persistAnalysisResult(Run run) {
    reportStage(run.fileId, run.plan, 4);
    long t = System.currentTimeMillis();
    AnalysisResultEntity analysis = run.analysis;
    PcapParserService.PcapAnalysisResult parseResult = run.parseResult;

    analysis.setPacketCount(parseResult.getPacketCount());
    analysis.setTotalBytes(parseResult.getTotalBytes());
    analysis.setStartTime(parseResult.getStartTime());
    analysis.setEndTime(parseResult.getEndTime());
    if (parseResult.getStartTime() != null && parseResult.getEndTime() != null) {
      Duration duration = Duration.between(parseResult.getStartTime(), parseResult.getEndTime());
      analysis.setDurationMs(duration.toMillis());
    }

    Map<String, Object> protocolStats = new HashMap<>();
    parseResult
        .getProtocolCounts()
        .forEach(
            (protocol, count) -> {
              Map<String, Object> stat = new HashMap<>();
              stat.put("packetCount", count);
              stat.put("bytes", parseResult.getProtocolBytes().getOrDefault(protocol, 0L));
              stat.put("percentage", (count.doubleValue() / parseResult.getPacketCount()) * 100);
              protocolStats.put(protocol, stat);
            });
    analysis.setProtocolStats(protocolStats);
    analysis.setStatus(AnalysisResultEntity.AnalysisStatus.COMPLETED);
    analysisResultRepository.save(analysis);
    log.info("[{}] [5/7] Analysis result saved: {}ms", run.fileId, System.currentTimeMillis() - t);
  }

  // ── Stage 6: finalize conversations ─────────────────────────────────────────

  /**
   * Updates each conversation row — already inserted as a stub during stage 2, with its packets
   * already streamed there too (#779) — with the fields that were not known until later: the final
   * aggregates (packet count, byte count, end time), the initiator once the opening SYN was seen,
   * and every field stage 4 (signatures, classification, hostnames) filled in on the in-memory
   * {@code ConversationInfo}. No packet writes happen here any more; the name is kept for the
   * pipeline's benefit ("stage 6 of 7" in logs and progress) rather than renamed to something only
   * this method's body would justify.
   */
  private void persistConversationsAndPackets(Run run) {
    reportStage(run.fileId, run.plan, 5);
    long t = System.currentTimeMillis();
    UUID fileId = run.fileId;

    int convIndex = 0;
    List<UUID> savedConversationIds = new ArrayList<>();

    for (PcapParserService.ConversationInfo convInfo : run.parseResult.getConversations()) {
      ConversationEntity conversation =
          entityManager.getReference(ConversationEntity.class, convInfo.getEntityId());
      conversation.setInitiatorIp(convInfo.getInitiatorIp());
      // The most specific label the connection showed ("TLSV1.2" rather than its SYN's "TCP").
      conversation.setProtocol(convInfo.getProtocol());
      conversation.setTransport(convInfo.getTransport());
      conversation.setBytesSrcToDst(convInfo.getBytesSrcToDst());
      conversation.setBytesDstToSrc(convInfo.getBytesDstToSrc());
      conversation.setPacketsSrcToDst(convInfo.getPacketsSrcToDst());
      conversation.setPacketsDstToSrc(convInfo.getPacketsDstToSrc());
      conversation.setDurationMs(convInfo.getStartTime() == null || convInfo.getEndTime() == null ? null
          : java.time.Duration.between(convInfo.getStartTime(), convInfo.getEndTime()).toMillis());
      conversation.setSrcMac(convInfo.getSrcMac());
      conversation.setDstMac(convInfo.getDstMac());
      conversation.setConnectionOutcome(
          convInfo.getConnectionOutcome() == null ? null : convInfo.getConnectionOutcome().name());
      conversation.setInitiatorPort(convInfo.getInitiatorPort());
      conversation.setAppName(convInfo.getAppName());
      conversation.setTsharkProtocol(convInfo.getTsharkProtocol());
      conversation.setVlanId(convInfo.getVlanId());
      conversation.setFragmentedPackets(convInfo.getFragmentedPackets());
      conversation.setCategory(convInfo.getCategory());
      conversation.setHostname(convInfo.getHostname());
      conversation.setJa3Client(convInfo.getJa3Client());
      conversation.setJa3Server(convInfo.getJa3Server());
      conversation.setJa4Client(convInfo.getJa4Client());
      conversation.setTlsVersion(convInfo.getTlsVersion());
      if (convInfo.getTlsCert() != null) {
        var cert = convInfo.getTlsCert();
        conversation.setTlsSans(cert.sans().toArray(String[]::new));
        conversation.setTlsKeyType(cert.keyType());
        conversation.setTlsKeyBits(cert.keyBits());
        conversation.setTlsSigAlg(
            cert.signatureAlgorithm() == null || cert.signatureAlgorithm().length() <= 64
                ? cert.signatureAlgorithm()
                : cert.signatureAlgorithm().substring(0, 64));
        conversation.setTlsSelfSigned(cert.selfSigned());
        conversation.setTlsChainLength(cert.chainLength());
      }
      conversation.setTlsIssuer(convInfo.getTlsIssuer());
      conversation.setTlsSubject(convInfo.getTlsSubject());
      conversation.setTlsNotBefore(convInfo.getTlsNotBefore());
      conversation.setTlsNotAfter(convInfo.getTlsNotAfter());
      conversation.setFlowRisks(toNullableArray(convInfo.getFlowRisks()));
      conversation.setCustomSignatures(toNullableArray(convInfo.getCustomSignatures()));
      conversation.setSuricataAlerts(toNullableArray(convInfo.getSuricataAlerts()));
      conversation.setHttpUserAgents(toNullableArray(convInfo.getHttpUserAgents()));
      conversation.setPacketCount(convInfo.getPacketCount());
      conversation.setTotalBytes(convInfo.getTotalBytes());
      conversation.setEndTime(convInfo.getEndTime());

      savedConversationIds.add(convInfo.getEntityId());

      if (++convIndex % JPA_FLUSH_INTERVAL == 0) {
        entityManager.flush();
        entityManager.clear();
        log.info(
            "[{}] [6/7] Finalize progress: {}/{} conversations",
            fileId,
            convIndex,
            run.parseResult.getConversations().size());
      }
    }

    run.savedConversationIds = savedConversationIds;
    saveIdsAlerts(fileId, run.parseResult.getConversations());
    log.info(
        "[{}] [6/7] Conversations finalized: {}ms  ({} conversations)",
        fileId,
        System.currentTimeMillis() - t,
        run.parseResult.getConversations().size());
  }

  /**
   * Per conversation, how many alerts fired and how many records were kept (#1284), so a count built
   * on the records can say when it's only the first of them.
   */
  static List<com.tracepcap.analysis.entity.IdsAlertCountEntity> alertCounts(
      UUID fileId, List<PcapParserService.ConversationInfo> conversations,
      List<com.tracepcap.analysis.entity.IdsAlertEntity> rows) {
    Map<UUID, Integer> kept = new HashMap<>();
    rows.forEach(r -> kept.merge(r.getConversationId(), 1, Integer::sum));
    List<com.tracepcap.analysis.entity.IdsAlertCountEntity> out = new ArrayList<>();
    // A flow shared by two conversations (DHCP clients split by MAC, say) is counted under the first
    // saved one, as its records are (see saveIdsAlerts).
    Set<String> counted = new HashSet<>();
    for (PcapParserService.ConversationInfo c : conversations) {
      if (c.getEntityId() == null) continue;
      int k = kept.getOrDefault(c.getEntityId(), 0);
      boolean first = c.getIdsAlertFlow() == null || counted.add(c.getIdsAlertFlow());
      int total = Math.max(first ? c.getIdsAlertTotal() : 0, k);
      if (total == 0) continue;
      out.add(com.tracepcap.analysis.entity.IdsAlertCountEntity.builder()
          .conversationId(c.getEntityId()).fileId(fileId).srcIp(c.getSrcIp()).dstIp(c.getDstIp())
          .total(total).kept(k).build());
    }
    return out;
  }

  /** Each Suricata alert in full (#1265). Never fatal: the conversations carry the alert messages. */
  private void saveIdsAlerts(UUID fileId, List<PcapParserService.ConversationInfo> conversations) {
    List<com.tracepcap.analysis.entity.IdsAlertEntity> rows = new ArrayList<>();
    // One alert once: conversations sharing a flow key (DHCP clients split by MAC, say) are each
    // handed the same alert record, and storing it under each multiplied every count built on them.
    java.util.Set<SuricataService.AlertEvent> stored =
        java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
    for (PcapParserService.ConversationInfo c : conversations) {
      if (c.getEntityId() == null) continue;
      for (SuricataService.AlertEvent e : c.getIdsAlertEvents()) {
        if (!stored.add(e)) continue;
        rows.add(
            com.tracepcap.analysis.entity.IdsAlertEntity.builder()
                .fileId(fileId)
                .conversationId(c.getEntityId())
                .alertTime(e.time())
                .srcIp(e.srcIp())
                .srcPort(e.srcPort())
                .dstIp(e.dstIp())
                .dstPort(e.dstPort())
                .sid(e.sid())
                .gid(e.gid())
                .rev(e.rev())
                .signature(e.signature())
                .category(e.category())
                .severity(e.severity())
                .signatureSeverity(e.meta("signature_severity"))
                .confidence(e.meta("confidence"))
                .attackTarget(e.meta("attack_target"))
                .metadata(e.metadata())
                .httpMethod(e.httpMethod())
                .httpHost(e.httpHost())
                .httpUrl(e.httpUrl())
                .httpUserAgent(e.httpUserAgent())
                .httpStatus(e.httpStatus())
                .build());
      }
    }
    List<com.tracepcap.analysis.entity.SuricataAnomalyEntity> anomalies = new ArrayList<>();
    // Once each, as for alerts: conversations sharing a flow key are handed the same anomaly.
    java.util.Set<SuricataService.Anomaly> storedAnomalies =
        java.util.Collections.newSetFromMap(new java.util.IdentityHashMap<>());
    for (PcapParserService.ConversationInfo c : conversations) {
      if (c.getEntityId() == null) continue;
      for (SuricataService.Anomaly a : c.getSuricataAnomalies()) {
        if (!storedAnomalies.add(a)) continue;
        anomalies.add(com.tracepcap.analysis.entity.SuricataAnomalyEntity.builder()
            .fileId(fileId).conversationId(c.getEntityId()).time(a.time()).srcIp(a.srcIp())
            .dstIp(a.dstIp()).type(a.type()).layer(a.layer()).appProto(a.appProto())
            .event(a.event()).build());
      }
    }
    // Apart, so a failed anomaly write can't take the alert records with it.
    boolean recordsSaved = false;
    try {
      idsAlertWriter.replaceAlerts(fileId, rows);
      recordsSaved = true;
    } catch (Exception ex) {
      log.warn("[{}] Saving {} IDS alert records failed: {}", fileId, rows.size(), ex.getMessage());
    }
    try {
      // Kept is what's in ids_alerts: none, if that write failed.
      idsAlertWriter.replaceAlertCounts(fileId, alertCounts(fileId, conversations, recordsSaved ? rows : List.of()));
    } catch (Exception ex) {
      log.warn("[{}] Saving IDS alert counts failed: {}", fileId, ex.getMessage());
    }
    try {
      idsAlertWriter.replaceAnomalies(fileId, anomalies);
    } catch (Exception ex) {
      log.warn("[{}] Saving {} protocol anomalies failed: {}", fileId, anomalies.size(), ex.getMessage());
    }
    List<com.tracepcap.analysis.entity.RemoteOperationEntity> ops = new ArrayList<>();
    for (PcapParserService.ConversationInfo c : conversations) {
      if (c.getEntityId() == null) continue;
      for (SmbRpcRecords.Operation o : c.getRemoteOperations()) {
        ops.add(com.tracepcap.analysis.entity.RemoteOperationEntity.builder()
            .fileId(fileId).conversationId(c.getEntityId()).firstTime(o.firstTime())
            .clientIp(o.client()).serverIp(o.server()).kind(o.kind()).share(o.share())
            .path(o.path()).interfaceUuid(o.interfaceUuid()).opnum(o.opnum()).bytes(o.bytes())
            .status(o.status()).count(o.count()).build());
      }
    }
    try {
      idsAlertWriter.replaceRemoteOperations(fileId, ops);
    } catch (Exception ex) {
      log.warn("[{}] Saving {} SMB/RPC operations failed: {}", fileId, ops.size(), ex.getMessage());
    }
    List<com.tracepcap.analysis.entity.KerberosExchangeEntity> krb = new ArrayList<>();
    for (PcapParserService.ConversationInfo c : conversations) {
      if (c.getEntityId() == null) continue;
      for (KerberosRecords.Exchange x : c.getKerberosExchanges()) {
        krb.add(com.tracepcap.analysis.entity.KerberosExchangeEntity.builder()
            .fileId(fileId).conversationId(c.getEntityId()).firstTime(x.firstTime())
            .clientIp(x.client()).kdcIp(x.kdc()).msgType(x.msgType()).account(x.account())
            .service(x.service()).realm(x.realm()).errorCode(x.errorCode())
            .encryption(x.encryption()).weak(x.weak()).count(x.count()).build());
      }
    }
    try {
      idsAlertWriter.replaceKerberosExchanges(fileId, krb);
    } catch (Exception ex) {
      log.warn("[{}] Saving {} Kerberos replies failed: {}", fileId, krb.size(), ex.getMessage());
    }
  }

  /**
   * The optional stages, then the completion event (#1372). Nothing here may reach the caller's
   * failure path: the analysis is committed, and marking it FAILED now would be a lie. The event
   * goes last, so the auto story and identity adjudication see the extracted files.
   */
  private void afterCommit(Run run) {
    try {
      warmGeoCache(run);
    } catch (Throwable t) {
      log.warn("[{}] Geo enrichment pre-warm failed: {}", run.fileId, t.toString());
    }
    try {
      extractEmbeddedFiles(run);
    } catch (Throwable t) {
      log.error("[{}] File extraction failed", run.fileId, t);
      recordExtractionFailure(run.fileId);
    } finally {
      // Extraction reports its stage after the analysis cleared its progress, which put the entry
      // back; without this it stayed, read by every instance as "still analysing" (#1391).
      analysisProgressService.clear(run.fileId);
    }
    try {
      // AFTER_COMMIT listeners (identity adjudication, the auto story) need a transaction to
      // commit; the pipeline never learns who is listening (#512 slice 5).
      pipelineTx().executeWithoutResult(s -> eventPublisher.publishEvent(new AnalysisCompletedEvent(run.fileId)));
    } catch (Throwable t) {
      log.error("[{}] Couldn't announce the completed analysis", run.fileId, t);
    }
  }

  /** What the Files tab shows when extraction failed; the details are in the log. */
  static final String EXTRACTION_FAILED_MESSAGE =
      "Something went wrong while extracting files from this capture. The backend log has the details.";

  private void recordExtractionFailure(UUID fileId) {
    try {
      analysisRecordService.markExtraction(fileId, FileEntity.EXTRACTION_FAILED, EXTRACTION_FAILED_MESSAGE);
    } catch (Exception markEx) {
      log.error("[{}] Couldn't record the extraction failure: {}", fileId, markEx.getMessage());
    }
  }

  // ── Stage 7: carve embedded files ───────────────────────────────────────────

  /**
   * Optional, and never fatal: a capture with unreadable payloads is still a valid analysis. Runs
   * after the analysis committed, in its own transaction (#1372), so a failure rolls back only the
   * extracted files; the file's extraction status says how it went.
   */
  private void extractEmbeddedFiles(Run run) {
    long t = System.currentTimeMillis();
    if (!run.file.isEnableFileExtraction()) {
      log.info("[{}] [7/7] File extraction: skipped", run.fileId);
      return;
    }
    // Only in the plan when enabled — index 6.
    reportStage(run.fileId, run.plan, 6);
    try {
      pipelineTx()
          .executeWithoutResult(
              status -> {
                FileEntity file =
                    fileRepository
                        .findById(run.fileId)
                        .orElseThrow(() -> new ResourceNotFoundException("File not found: " + run.fileId));
                fileExtractionStage.extractFiles(file, run.pcap, run.savedConversationIds);
                file.setExtractionStatus(FileEntity.EXTRACTION_DONE);
                file.setExtractionError(null);
                fileRepository.save(file);
              });
      log.info("[{}] [7/7] File extraction: {}ms", run.fileId, System.currentTimeMillis() - t);
    } catch (Exception e) {
      log.warn("[{}] [7/7] File extraction failed ({}ms)", run.fileId, System.currentTimeMillis() - t, e);
      recordExtractionFailure(run.fileId);
    }
  }

  // ── Completion ──────────────────────────────────────────────────────────────

  private void completeFile(Run run) {
    FileEntity file = run.file;
    PcapParserService.PcapAnalysisResult parseResult = run.parseResult;

    file.setStatus(com.tracepcap.file.entity.FileEntity.FileStatus.COMPLETED);
    // Extraction runs after this commits (#1372); until it ends, the Files tab says it's running.
    file.setExtractionStatus(file.isEnableFileExtraction() ? FileEntity.EXTRACTION_RUNNING : null);
    file.setExtractionError(null);
    file.setExtractionStartedAt(file.isEnableFileExtraction() ? java.time.LocalDateTime.now() : null);
    file.setExtractionOwner(file.isEnableFileExtraction() && instances != null ? instances.id() : null);
    file.setPacketCount(
        parseResult.getPacketCount() != null ? parseResult.getPacketCount().intValue() : null);
    file.setTotalBytes(parseResult.getTotalBytes());
    file.setStartTime(parseResult.getStartTime());
    file.setEndTime(parseResult.getEndTime());
    file.setDuration(run.analysis.getDurationMs());
    fileRepository.save(file);
    // AnalysisCompletedEvent is published after the optional stages (afterCommit), not here.
  }

  // One snapshot for all its queries: a re-analysis rewriting the file mid-request mustn't mix
  // old and new rows into one summary.
  @Transactional(readOnly = true, isolation = org.springframework.transaction.annotation.Isolation.REPEATABLE_READ)
  public AnalysisSummaryResponse getAnalysisSummary(UUID fileId) {
    AnalysisResultEntity analysis =
        analysisResultRepository
            .findByFileId(fileId)
            .orElseThrow(
                () -> new ResourceNotFoundException("Analysis not found for file: " + fileId));

    FileEntity file = analysis.getFile();

    // Convert time to Unix timestamps (milliseconds)
    Long startTimeMs =
        com.tracepcap.common.time.ServerTime.toEpochMilliOrNull(analysis.getStartTime());
    Long endTimeMs =
        com.tracepcap.common.time.ServerTime.toEpochMilliOrNull(analysis.getEndTime());
    Long uploadTimeMs =
        com.tracepcap.common.time.ServerTime.toEpochMilliOrNull(file.getUploadedAt());

    // Build protocol distribution
    List<AnalysisSummaryResponse.ProtocolStat> protocolDistribution = new ArrayList<>();
    if (analysis.getProtocolStats() != null) {
      analysis
          .getProtocolStats()
          .forEach(
              (protocol, statsObj) -> {
                @SuppressWarnings("unchecked")
                Map<String, Object> stats = (Map<String, Object>) statsObj;
                protocolDistribution.add(
                    AnalysisSummaryResponse.ProtocolStat.builder()
                        .protocol(protocol)
                        .count(((Number) stats.get("packetCount")).longValue())
                        .bytes(
                            stats.get("bytes") != null
                                ? ((Number) stats.get("bytes")).longValue()
                                : 0L)
                        .percentage((Double) stats.get("percentage"))
                        .build());
              });
    }

    // Sums and lists come from aggregate queries: loading a scan capture's 200k conversations to
    // add them up held them all in the heap (#1377).
    Map<String, long[]> appStatsMap = new java.util.TreeMap<>();
    for (Object[] row : conversationRepository.sumTrafficByApp(fileId)) {
      appStatsMap.put((String) row[0], new long[] {longOf(row[1]), longOf(row[2])});
    }
    List<AnalysisSummaryResponse.DetectedApplication> allApps =
        appStatsMap.entrySet().stream()
            .map(
                e ->
                    AnalysisSummaryResponse.DetectedApplication.builder()
                        .name(e.getKey())
                        .packetCount(e.getValue()[0])
                        .bytes(e.getValue()[1])
                        .build())
            .collect(Collectors.toList());
    boolean appsTruncated = overviewAppsLimited && allApps.size() > overviewAppsMax;
    List<AnalysisSummaryResponse.DetectedApplication> detectedApplications =
        appsTruncated ? allApps.subList(0, overviewAppsMax) : allApps;

    List<String> detectedL7Protocols =
        conversationRepository.findDistinctTsharkProtocols(fileId).stream()
            .map(TsharkEnrichmentService::normalizeL7Protocol)
            .distinct()
            .sorted()
            .collect(Collectors.toList());

    Map<String, long[]> catStatsMap = new java.util.TreeMap<>();
    for (Object[] row : conversationRepository.sumTrafficByCategory(fileId)) {
      catStatsMap.put((String) row[0], new long[] {longOf(row[1]), longOf(row[2])});
    }
    long totalCatPackets = catStatsMap.values().stream().mapToLong(a -> a[0]).sum();
    List<AnalysisSummaryResponse.CategoryStat> categoryDistribution =
        catStatsMap.entrySet().stream()
            .map(
                e ->
                    AnalysisSummaryResponse.CategoryStat.builder()
                        .category(e.getKey())
                        .count(e.getValue()[0])
                        .bytes(e.getValue()[1])
                        .percentage(
                            totalCatPackets > 0
                                ? (e.getValue()[0] * 100.0 / totalCatPackets)
                                : 0.0)
                        .build())
            .sorted(
                java.util.Comparator.comparingLong(AnalysisSummaryResponse.CategoryStat::getCount)
                    .reversed())
            .collect(Collectors.toList());

    long securityAlertCount = conversationRepository.countWithSecuritySignals(fileId);

    List<String> triggeredCustomRules =
        conversationRepository.findTriggeredCustomRules(fileId).stream()
            .sorted()
            .collect(Collectors.toList());

    List<AnalysisSummaryResponse.ConversationSummary> topConversations =
        conversationRepository
            .findTopByFileIdOrderByTotalBytesDesc(
                fileId, org.springframework.data.domain.PageRequest.of(0, 10))
            .stream()
            .map(
                conv ->
                    AnalysisSummaryResponse.ConversationSummary.builder()
                        .id(conv.getId().toString())
                        .srcIp(conv.getSrcIp())
                        .srcPort(conv.getSrcPort())
                        .dstIp(conv.getDstIp())
                        .dstPort(conv.getDstPort())
                        .protocol(conv.getProtocol())
                        .appName(conv.getAppName())
                        .hostname(conv.getHostname())
                        .startTime(
                            com.tracepcap.common.time.ServerTime.toEpochMilliOrNull(
                                conv.getStartTime()))
                        .endTime(
                            com.tracepcap.common.time.ServerTime.toEpochMilliOrNull(
                                conv.getEndTime()))
                        .packetCount(conv.getPacketCount())
                        .totalBytes(conv.getTotalBytes())
                        .flowRisks(
                            conv.getFlowRisks() != null
                                ? Arrays.asList(conv.getFlowRisks())
                                : List.of())
                        .customSignatures(
                            conv.getCustomSignatures() != null
                                ? Arrays.asList(conv.getCustomSignatures())
                                : List.of())
                        .suricataAlerts(
                            conv.getSuricataAlerts() != null
                                ? Arrays.asList(conv.getSuricataAlerts())
                                : List.of())
                        .build())
            .collect(Collectors.toList());

    List<AnalysisSummaryResponse.UniqueHost> uniqueHosts = new ArrayList<>();
    for (Object[] row : conversationRepository.findEndpointsByFileId(fileId)) {
      uniqueHosts.add(
          AnalysisSummaryResponse.UniqueHost.builder()
              .ip((String) row[0])
              .port(row[1] == null ? null : ((Number) row[1]).intValue())
              .build());
    }
    uniqueHosts.sort(
        java.util.Comparator.comparing(
            AnalysisSummaryResponse.UniqueHost::getIp, com.tracepcap.common.net.Cidr.ADDRESS_ORDER));

    return AnalysisSummaryResponse.builder()
        .analysisId(analysis.getId())
        .fileId(file.getId().toString())
        .fileName(file.getFileName())
        .fileSize(file.getFileSize())
        .uploadTime(uploadTimeMs)
        .totalPackets(analysis.getPacketCount())
        .timeRange(
            startTimeMs != null && endTimeMs != null ? List.of(startTimeMs, endTimeMs) : List.of())
        .protocolDistribution(protocolDistribution)
        .totalConversations(conversationRepository.countByFileId(fileId))
        .topConversations(topConversations)
        .securityAlertCount(securityAlertCount)
        .triggeredCustomRules(triggeredCustomRules)
        .uniqueHosts(uniqueHosts)
        .detectedApplications(detectedApplications)
        .detectedApplicationsTruncated(appsTruncated)
        .detectedL7Protocols(detectedL7Protocols)
        .categoryDistribution(categoryDistribution)
        // Legacy fields
        .startTime(analysis.getStartTime())
        .endTime(analysis.getEndTime())
        .durationMs(analysis.getDurationMs())
        .status(analysis.getStatus().name())
        .errorMessage(analysis.getErrorMessage())
        .analyzedAt(analysis.getCreatedAt())
        .build();
  }

  @Transactional(readOnly = true)
  public ProtocolStatsResponse getProtocolStats(UUID fileId) {
    AnalysisResultEntity analysis =
        analysisResultRepository
            .findByFileId(fileId)
            .orElseThrow(
                () -> new ResourceNotFoundException("Analysis not found for file: " + fileId));

    Map<String, ProtocolStatsResponse.ProtocolStat> protocols = new HashMap<>();

    if (analysis.getProtocolStats() != null) {
      analysis
          .getProtocolStats()
          .forEach(
              (protocol, statsObj) -> {
                @SuppressWarnings("unchecked")
                Map<String, Object> stats = (Map<String, Object>) statsObj;

                protocols.put(
                    protocol,
                    ProtocolStatsResponse.ProtocolStat.builder()
                        .packetCount(((Number) stats.get("packetCount")).longValue())
                        .bytes(
                            stats.get("bytes") != null
                                ? ((Number) stats.get("bytes")).longValue()
                                : 0L)
                        .percentage((Double) stats.get("percentage"))
                        .build());
              });
    }

    return ProtocolStatsResponse.builder().fileId(fileId).protocols(protocols).build();
  }


  @Transactional(readOnly = true)
  public List<ConversationResponse> getSecurityAlerts(UUID fileId) {
    List<ConversationEntity> conversations = conversationRepository.findByFileIdWithRisks(fileId);
    // Who was logged in on each endpoint at the alert's start (#812 follow-up).
    var accounts =
        windowsLogonLookup.accountsAtTime(
            fileId,
            conversations.stream()
                .flatMap(c -> java.util.stream.Stream.of(c.getSrcIp(), c.getDstIp()))
                .filter(ip -> ip != null && !ip.isBlank())
                .collect(Collectors.toSet()));

    return conversations.stream()
        .map(
            conv -> {
              Duration duration =
                  (conv.getStartTime() != null && conv.getEndTime() != null)
                      ? Duration.between(conv.getStartTime(), conv.getEndTime())
                      : Duration.ZERO;
              return ConversationResponse.builder()
                  .conversationId(conv.getId())
                  .srcIp(conv.getSrcIp())
                  .srcPort(conv.getSrcPort())
                  .dstIp(conv.getDstIp())
                  .dstPort(conv.getDstPort())
                  .protocol(conv.getProtocol())
                  .appName(conv.getAppName())
                  .category(conv.getCategory())
                  .hostname(conv.getHostname())
                  .ja3Client(conv.getJa3Client())
                  .ja3Server(conv.getJa3Server())
                  .ja4Client(conv.getJa4Client())
                  .tlsVersion(conv.getTlsVersion())
                  .connectionOutcome(conv.getConnectionOutcome())
                  .bytesSrcToDst(conv.getBytesSrcToDst())
                  .bytesDstToSrc(conv.getBytesDstToSrc())
                  .tlsIssuer(conv.getTlsIssuer())
                  .tlsSubject(conv.getTlsSubject())
                  .tlsNotBefore(conv.getTlsNotBefore())
                  .tlsNotAfter(conv.getTlsNotAfter())
                  .flowRisks(toList(conv.getFlowRisks()))
                  .customSignatures(toList(conv.getCustomSignatures()))
                  .suricataAlerts(toList(conv.getSuricataAlerts()))
                  .httpUserAgents(toList(conv.getHttpUserAgents()))
                  .packetCount(conv.getPacketCount())
                  .totalBytes(conv.getTotalBytes())
                  .startTime(conv.getStartTime())
                  .endTime(conv.getEndTime())
                  .durationMs(duration.toMillis())
                  .build();
            })
        .map(r -> r.withAccountsFrom(accounts))
        .collect(Collectors.toList());
  }


  /**
   * Get analysis result entity by file ID (for status checking) Returns null if analysis doesn't
   * exist yet
   */
  @Transactional(readOnly = true)
  public AnalysisResultEntity getAnalysisResultByFileId(UUID fileId) {
    return analysisResultRepository.findByFileId(fileId).orElse(null);
  }


  /** Converts a nullable String array to an immutable list; returns empty list for null. */
  private static List<String> toList(String[] arr) {
    return arr != null ? Arrays.asList(arr) : List.of();
  }

  /**
   * Converts a list to a String array for PostgreSQL array storage. Returns null for empty lists so
   * the DB column stores NULL rather than an empty array.
   */
  private static String[] toNullableArray(List<String> list) {
    return (list == null || list.isEmpty()) ? null : list.toArray(new String[0]);
  }

  /** Collected output of all service-log extractors: which roles each IP serves, plus suspicions. */
  private record ServiceLogOutcome(
      Map<String, Set<String>> rolesByIp, List<HostServiceSuspicion> suspicions) {}

  /**
   * Runs every registered {@link HostServiceLogExtractor} over the capture. Each extractor persists
   * its own activity-log rows and reports which hosts serve its role + any suspicious ones. Returns
   * the per-IP role map (fed into device classification) and the combined suspicion list. A new
   * service role just adds an extractor bean — nothing here changes.
   */
  private ServiceLogOutcome runServiceLogExtractors(FileEntity file, File pcap) {
    Map<String, Set<String>> rolesByIp = new HashMap<>();
    List<HostServiceSuspicion> suspicions = new ArrayList<>();
    for (HostServiceLogExtractor extractor : hostServiceLogExtractors) {
      try {
        HostServiceLogResult result = extractor.extractAndPersist(file, pcap);
        result
            .roleByServerIp()
            .forEach(
                (ip, role) ->
                    rolesByIp.computeIfAbsent(ip, k -> new LinkedHashSet<>()).add(role));
        suspicions.addAll(result.suspicions());
      } catch (Exception e) {
        log.warn("Host service log extractor '{}' failed: {}", extractor.role(), e.getMessage());
      }
    }
    return new ServiceLogOutcome(rolesByIp, suspicions);
  }

  /**
   * Flags the host classifications named in {@code suspicions}. A new service role adds one {@code
   * if} branch mapping its role to the relevant flag — nothing else changes.
   */
  /**
   * Persist the distinct source MACs observed per IP (#461). Only IPs with more than one MAC carry
   * overlap signal, but we store all pairings so the detector can present the full evidence.
   */
  private void persistIpMacObservations(
      FileEntity file,
      Map<String, LinkedHashSet<String>> macsByIp,
      Map<String, Map<String, LocalDateTime[]>> windows) {
    if (macsByIp == null || macsByIp.isEmpty()) return;
    List<IpMacObservationEntity> rows = new ArrayList<>();
    macsByIp.forEach(
        (ip, macs) ->
            macs.forEach(
                mac -> {
                  LocalDateTime[] w = windows == null ? null : windows.getOrDefault(ip, Map.of()).get(mac);
                  rows.add(
                      IpMacObservationEntity.builder()
                          .fileId(file.getId())
                          .ip(ip)
                          .mac(mac)
                          .firstSeen(w == null ? null : w[0])
                          .lastSeen(w == null ? null : w[1])
                          .build());
                }));
    if (!rows.isEmpty()) ipMacObservationRepository.saveAll(rows);
  }

  private void persistTtlWindows(UUID fileId, Map<String, Map<String, PcapParserService.TtlWindow>> windows) {
    if (windows == null || windows.isEmpty()) return;
    List<HostTtlWindowEntity> rows = new ArrayList<>();
    windows.forEach((ip, byTtl) -> byTtl.forEach((k, w) -> rows.add(
        HostTtlWindowEntity.builder()
            .fileId(fileId)
            .ip(ip)
            .ttl(w.ttl())
            .mac(w.mac())
            .firstSeen(w.first())
            .lastSeen(w.last())
            .packets(w.packets())
            .build())));
    hostTtlWindowRepository.saveAll(rows);
  }

  private void applyServiceLogSuspicions(
      List<HostClassificationEntity> hostClassifications, List<HostServiceSuspicion> suspicions) {
    if (suspicions.isEmpty()) return;
    Map<String, HostClassificationEntity> byIp = new HashMap<>();
    for (HostClassificationEntity h : hostClassifications) {
      byIp.put(h.getIp(), h);
    }
    for (HostServiceSuspicion s : suspicions) {
      HostClassificationEntity host = byIp.get(s.ip());
      if (host == null) continue; // external server with no classification — skip silently
      if (ServiceLogRoles.DNS.equals(s.role())) {
        host.setDnsSuspicious(true);
      }
      // Future roles: else if (HttpEndpointLogExtractor.ROLE.equals(s.role())) host.setWebSuspicious(true);
    }
  }

  /**
   * Records the signed-in Windows user on each host from its Kerberos/LDAP claims (#809). Done here,
   * in the analysis module, rather than inside the classifier: mutating {@link
   * HostClassificationEntity} is this module's own concern, and keeping it out of {@code
   * hostclassification} avoids a cross-module entity dependency there. The classifier still receives
   * the claims to vote the host toward LAPTOP_DESKTOP; this only fills the display attribute.
   *
   * <p>Trust ordering matches {@code WindowsDomainAuthSignal}: a Kerberos AS-REQ principal (the
   * client authenticated as it) outranks an LDAP-DN lookup name. When several principals of the
   * winning source appear (a shared machine), the first observed is recorded; the full set stays
   * visible in the classification evidence.
   */
  /**
   * Device types where an LDAP lookup is not taken as a sign-in (#812 decision 1): servers and
   * routers look users up all day (directory sync, mail, file ACLs). String literals because
   * DeviceTypes lives in hostclassification, which analysis must not depend on.
   */
  private static final Set<String> NO_LDAP_SIGN_IN =
      Set.of("SERVER", "ROUTER", "DNS_SERVER", "WEB_SERVER", "API_SERVER");

  /**
   * Sets the host's sign-in label (#812). A name is only set when exactly one account is in
   * question; with more, loggedInUserCount says how many and the UI shows the timeline instead of
   * picking one. Kerberos logins decide when present. Otherwise LDAP lookups in the default Users
   * folder do, except on server/router hosts.
   */
  private void applyWindowsSignIn(
      List<HostClassificationEntity> hostClassifications,
      Map<String, List<WindowsIdentityResolverService.Claim>> windowsIdentityClaimsByIp,
      Map<String, Map<String, String>> fullNamesByIp) {
    if (windowsIdentityClaimsByIp.isEmpty()) return;
    for (HostClassificationEntity host : hostClassifications) {
      List<WindowsIdentityResolverService.Claim> claims =
          windowsIdentityClaimsByIp.getOrDefault(host.getIp(), List.of());
      // Kerberos and NTLM sign-ins (#1234) both mean the host signed in as the account.
      List<WindowsIdentityResolverService.Claim> signIns = claims.stream()
          .filter(c -> WindowsIdentityResolverService.isSignIn(c.source())).toList();
      List<String> kerberos = distinctIgnoreCase(
          signIns.stream().map(WindowsIdentityResolverService.Claim::username).toList());
      List<String> ldap = NO_LDAP_SIGN_IN.contains(host.getDeviceType())
          ? List.<String>of()
          : claims.stream()
              .filter(c -> WindowsIdentityResolverService.SOURCE_LDAP_DN.equals(c.source()))
              .map(WindowsIdentityResolverService.Claim::username).distinct().toList();
      List<String> accounts = !kerberos.isEmpty() ? kerberos : ldap;
      host.setLoggedInUserCount(accounts.size());
      if (accounts.size() == 1) {
        host.setLoggedInUser(accounts.get(0));
        host.setLoggedInUserSource(!kerberos.isEmpty()
            ? (signIns.stream().anyMatch(c -> WindowsIdentityResolverService.SOURCE_KERBEROS_AS_REQ.equals(c.source()))
                ? WindowsIdentityResolverService.SOURCE_KERBEROS_AS_REQ
                : WindowsIdentityResolverService.SOURCE_NTLM_AUTH)
            : WindowsIdentityResolverService.SOURCE_LDAP_DN);
        // The person's name: what the domain controller said this account's full name is (SAMR),
        // else the one name an LDAP lookup gave.
        String samr = fullNamesByIp.getOrDefault(host.getIp(), Map.of())
            .get(accounts.get(0).toLowerCase(java.util.Locale.ROOT));
        if (samr != null) host.setLoggedInUserRealName(samr);
        else if (ldap.size() == 1) host.setLoggedInUserRealName(ldap.get(0));
      }
    }
  }

  /** Accounts once each, ignoring case: Kerberos and NTLM can spell the same account differently. */
  private static List<String> distinctIgnoreCase(List<String> names) {
    java.util.Map<String, String> seen = new java.util.LinkedHashMap<>();
    for (String n : names) seen.putIfAbsent(n.toLowerCase(java.util.Locale.ROOT), n);
    return List.copyOf(seen.values());
  }

  /** A SUM from a native query (numeric or bigint), as a long; null when there were no rows. */
  private static long longOf(Object n) {
    return n == null ? 0L : ((Number) n).longValue();
  }


  /** Each source's device votes, per host: LLDP/CDP, OS fingerprints (#1487), service announcements (#1458). */
  @SafeVarargs
  private static Map<String, List<com.tracepcap.analysis.spi.ClassificationHint>> votes(
      Map<String, List<com.tracepcap.analysis.spi.ClassificationHint>>... sources) {
    Map<String, List<com.tracepcap.analysis.spi.ClassificationHint>> out = new LinkedHashMap<>();
    for (var s : sources) s.forEach((ip, v) -> out.computeIfAbsent(ip, k -> new ArrayList<>()).addAll(v));
    return out;
  }
}
