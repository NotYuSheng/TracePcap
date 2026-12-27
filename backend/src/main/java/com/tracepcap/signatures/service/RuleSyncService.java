package com.tracepcap.signatures.service;

import com.tracepcap.analysis.service.PcapParserService.ConversationInfo;
import com.tracepcap.analysis.spi.ConversationLookup;
import com.tracepcap.analysis.spi.CustomSignatureStore;
import com.tracepcap.file.entity.FileEntity;
import com.tracepcap.file.repository.FileRepository;
import com.tracepcap.signatures.dto.RuleSyncStatusDto;
import com.tracepcap.signatures.entity.DetectionRuleEntity;
import com.tracepcap.signatures.repository.DetectionRuleRepository;
import com.tracepcap.signatures.service.RuleSync.Evaluation;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/**
 * Keeps rule matches in step with the rules (#925 phase 2).
 *
 * <ul>
 *   <li><b>Status:</b> a capture is <i>stale</i> for an enabled rule it hasn't been checked
 *       against at the rule's current version. A payload rule re-checked after retention deleted
 *       the packets is <i>uncheckable</i> at that version: its old matches are dropped, not shown
 *       as if current.
 *   <li><b>Re-apply</b> re-checks one capture's stale rules, in one transaction under the
 *       capture's lock, so it's safe to repeat and never half-applied.
 *   <li><b>Labels</b> ({@code custom_signatures}) are recomputed from the matches and the enabled
 *       rules: at once when a rule is switched off or on, renamed or deleted.
 * </ul>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class RuleSyncService {

  private final DetectionRuleRepository ruleRepository;
  private final RuleSync ruleSync;
  private final CustomSignatureService matcher;
  private final ConversationLookup conversationLookup;
  private final CustomSignatureStore labelStore;
  private final FileRepository fileRepository;
  private final com.tracepcap.monitor.repository.NetworkSnapshotRepository snapshotRepository;
  private final com.tracepcap.analysis.spi.RuleVoteRescorer rescorer;
  private final com.tracepcap.config.security.CurrentActor currentActor;
  private final org.springframework.context.ApplicationEventPublisher events;

  /**
   * What a rule change left to do on each capture, published once the change commits (#1377).
   * {@link RuleReapplyJobService} does it as a background job: on a 200k-host capture, rewriting
   * the labels and re-scoring the device types takes minutes, which a request mustn't wait for.
   */
  public record RulesChanged(Map<FollowUp, List<UUID>> byFollowUp, List<UUID> recheckRules, String actor) {}

  /**
   * What a capture needs after a rule change, strongest first: each does what the ones below it
   * do. The job kinds of the same names.
   */
  public enum FollowUp {
    /** A capture rule was saved: check it (and only it) against its capture, then re-score. */
    RECHECK,
    /** A rule was switched on or off, or deleted: rewrite the labels and re-score device types. */
    RESCORE,
    /** A rule was renamed: rewrite the labels. */
    RELABEL
  }

  private static final Object PENDING = new Object();

  /** The install-wide picture, for the Detection rules tab. */
  @Transactional(readOnly = true)
  public RuleSyncStatusDto overall() {
    Map<UUID, Map<UUID, Evaluation>> evals = ruleSync.evaluationsByFile();
    RulesByFile rules = rulesByFile();
    int stale = 0, uncheckable = 0;
    List<UUID> files = fileRepository.findCompletedIds();
    for (UUID f : files) {
      Map<UUID, Evaluation> e = evals.getOrDefault(f, Map.of());
      List<DetectionRuleEntity> forFile = rules.forFile(f);
      if (!staleRules(forFile, e).isEmpty()) stale++;
      if (!uncheckableRules(forFile, e).isEmpty()) uncheckable++;
    }
    return RuleSyncStatusDto.builder()
        .captures(files.size())
        .staleCaptures(stale)
        .uncheckableCaptures(uncheckable)
        .build();
  }

  /** One capture: which enabled rules it's out of date for, and which couldn't be re-checked. */
  @Transactional(readOnly = true)
  public RuleSyncStatusDto forFile(UUID fileId) {
    List<DetectionRuleEntity> rules = enabledRules(fileId);
    Map<UUID, Evaluation> e = ruleSync.evaluationsForFile(fileId);
    boolean completed =
        fileRepository.findById(fileId).map(f -> f.getStatus() == FileEntity.FileStatus.COMPLETED).orElse(false);
    List<String> stale = completed ? staleRules(rules, e).stream().map(DetectionRuleEntity::getName).toList() : List.of();
    List<String> unc = uncheckableRules(rules, e).stream().map(DetectionRuleEntity::getName).toList();
    return RuleSyncStatusDto.builder()
        .captures(1)
        .staleCaptures(stale.isEmpty() ? 0 : 1)
        .uncheckableCaptures(unc.isEmpty() ? 0 : 1)
        .staleRules(stale)
        .uncheckableRules(unc)
        .build();
  }

  /** Captures out of date for at least one enabled rule. */
  @Transactional(readOnly = true)
  public List<UUID> staleFiles() {
    RulesByFile rules = rulesByFile();
    Map<UUID, Map<UUID, Evaluation>> evals = ruleSync.evaluationsByFile();
    List<UUID> out = new ArrayList<>();
    for (UUID f : fileRepository.findCompletedIds()) {
      if (!staleRules(rules.forFile(f), evals.getOrDefault(f, Map.of())).isEmpty()) out.add(f);
    }
    return out;
  }

  /**
   * Re-checks one capture against the enabled rules it's stale for, and rewrites its labels. Runs
   * in its own transaction. Returns how many rules were checked (0 if it was already current or
   * isn't a completed capture).
   */
  /** What re-checking one capture did: how many rules, and what re-scoring rule votes changed. */
  public record ReapplyOutcome(int rulesChecked, com.tracepcap.analysis.spi.RuleVoteRescorer.Outcome rescore) {
    static final ReapplyOutcome NONE = new ReapplyOutcome(0, com.tracepcap.analysis.spi.RuleVoteRescorer.Outcome.NONE);
  }

  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public ReapplyOutcome reapply(UUID fileId, String actor) {
    FileEntity file = fileRepository.findById(fileId).orElse(null);
    if (file == null || file.getStatus() != FileEntity.FileStatus.COMPLETED) return ReapplyOutcome.NONE;
    ruleSync.lockFile(fileId);
    List<DetectionRuleEntity> stale = staleRules(enabledRules(fileId), ruleSync.evaluationsForFile(fileId));
    if (stale.isEmpty()) return ReapplyOutcome.NONE;
    return new ReapplyOutcome(stale.size(), check(file, stale, actor));
  }

  /**
   * Does what a rule change left to do on one capture (#1377), in its own transaction under the
   * capture's lock: the background half of the change.
   */
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public com.tracepcap.analysis.spi.RuleVoteRescorer.Outcome followUp(
      UUID fileId, FollowUp what, java.util.Collection<UUID> recheckRules, String actor) {
    FileEntity file = fileRepository.findById(fileId).orElse(null);
    if (file == null || file.getStatus() != FileEntity.FileStatus.COMPLETED) {
      return com.tracepcap.analysis.spi.RuleVoteRescorer.Outcome.NONE;
    }
    ruleSync.lockFile(fileId);
    if (what == FollowUp.RECHECK) {
      // Only the saved rules: the capture's other out-of-date rules wait for Re-apply, which takes
      // the global rules permission.
      List<DetectionRuleEntity> stale = new ArrayList<>(staleRules(enabledRules(fileId), ruleSync.evaluationsForFile(fileId)));
      stale.removeIf(r -> recheckRules == null || !recheckRules.contains(r.getId()));
      // check() rewrites the labels, and re-scores when a checked rule may vote.
      if (!stale.isEmpty()) {
        com.tracepcap.analysis.spi.RuleVoteRescorer.Outcome checked = check(file, stale, actor);
        if (stale.stream().anyMatch(r -> r.getScope() != DetectionRuleEntity.Scope.NETWORK)) return checked;
      } else {
        rewriteLabels(fileId);
      }
      // A capture rule switched off, or a promoted original removed, still takes its vote away.
      return rescoreVotes(fileId, actor);
    }
    rewriteLabels(fileId);
    return what == FollowUp.RESCORE
        ? rescoreVotes(fileId, actor)
        : com.tracepcap.analysis.spi.RuleVoteRescorer.Outcome.NONE;
  }

  /**
   * A capture rule was saved, or a promoted copy made from one: checks that rule against the
   * capture in a background job once the caller's transaction commits (#1377). It used to run in
   * the request, matching every conversation and rewriting every label.
   */
  @Transactional(propagation = Propagation.MANDATORY)
  public void recheckAfterCommit(UUID fileId, UUID ruleId) {
    queue(fileId, FollowUp.RECHECK, ruleId);
  }

  private com.tracepcap.analysis.spi.RuleVoteRescorer.Outcome check(
      FileEntity file, List<DetectionRuleEntity> stale, String actor) {
    UUID fileId = file.getId();
    boolean packetsGone = file.getPacketsPrunedAt() != null;
    List<DetectionRuleEntity> checkable = new ArrayList<>();
    List<DetectionRuleEntity> uncheckable = new ArrayList<>();
    for (DetectionRuleEntity r : stale) {
      (packetsGone && CustomSignatureService.isPayloadRule(r) ? uncheckable : checkable).add(r);
    }
    Map<UUID, List<UUID>> matched =
        checkable.isEmpty() ? Map.of() : matcher.evaluate(conversations(fileId), checkable);
    ruleSync.replaceResults(fileId, checkable, matched, uncheckable);
    rewriteLabels(fileId);
    log.info(
        "Checked {} rule(s) on {}: {} checked, {} couldn't be re-checked (packets deleted)",
        stale.size(), fileId, checkable.size(), uncheckable.size());
    // Network rules don't vote on device types, so checking only those can't change a vote.
    boolean mayVote = stale.stream().anyMatch(r -> r.getScope() != DetectionRuleEntity.Scope.NETWORK);
    return mayVote ? rescoreVotes(fileId, actor) : com.tracepcap.analysis.spi.RuleVoteRescorer.Outcome.NONE;
  }

  /**
   * Queues a capture's follow-up for once the caller's transaction commits (#1377). The captures
   * one transaction touches go into one job per follow-up, each capture under the strongest it
   * needs; a rolled-back change queues nothing.
   */
  /** What one transaction's rule changes left to do: per capture, and the rules to re-check. */
  private record Pending(Map<UUID, FollowUp> files, java.util.Set<UUID> recheckRules) {}

  private void queue(UUID fileId, FollowUp what) {
    queue(fileId, what, null);
  }

  private void queue(UUID fileId, FollowUp what, UUID recheckRule) {
    var pending = (Pending) TransactionSynchronizationManager.getResource(PENDING);
    if (pending == null) {
      Pending p = new Pending(new java.util.LinkedHashMap<>(), new java.util.LinkedHashSet<>());
      String actor = currentActor.username(); // the worker thread has no request to ask
      TransactionSynchronizationManager.bindResource(PENDING, p);
      TransactionSynchronizationManager.registerSynchronization(
          new TransactionSynchronization() {
            @Override
            public void beforeCommit(boolean readOnly) {
              // Published inside the change's transaction, so the job rows commit with it (or the
              // change fails); the listener starts them once it commits.
              if (p.files().isEmpty()) return;
              Map<FollowUp, List<UUID>> byFollowUp = new java.util.EnumMap<>(FollowUp.class);
              p.files().forEach((f, w) -> byFollowUp.computeIfAbsent(w, k -> new ArrayList<>()).add(f));
              events.publishEvent(new RulesChanged(byFollowUp, List.copyOf(p.recheckRules()), actor));
            }

            @Override
            public void afterCompletion(int status) {
              TransactionSynchronizationManager.unbindResourceIfPossible(PENDING);
            }
          });
      pending = p;
    }
    // Enum order is strength order: keep the stronger.
    pending.files().merge(fileId, what, (a, b) -> a.ordinal() <= b.ordinal() ? a : b);
    if (recheckRule != null) pending.recheckRules().add(recheckRule);
  }

  /**
   * Re-scores the capture's hosts with the rules' current device-type votes (#925): every enabled
   * global and capture rule that carries one, over its current matches. Joins the transaction.
   */
  private com.tracepcap.analysis.spi.RuleVoteRescorer.Outcome rescoreVotes(UUID fileId, String actor) {
    List<DetectionRuleEntity> voting = new ArrayList<>();
    voting.addAll(ruleRepository.findByScopeAndEnabledTrueOrderByNameAsc(DetectionRuleEntity.Scope.GLOBAL));
    voting.addAll(ruleRepository.findByScopeAndFileIdAndEnabledTrueOrderByNameAsc(DetectionRuleEntity.Scope.CAPTURE, fileId));
    voting.removeIf(r -> r.getDeviceType() == null || r.getDeviceType().isBlank());
    Map<UUID, List<UUID>> matched = ruleSync.matchesForFile(fileId, voting.stream().map(DetectionRuleEntity::getId).toList());
    Map<String, List<com.tracepcap.analysis.spi.ClassificationHint>> votes = Map.of();
    if (!matched.isEmpty()) {
      Map<UUID, ConversationInfo> byId = new java.util.HashMap<>();
      for (ConversationInfo c : conversations(fileId)) byId.put(c.getEntityId(), c);
      votes = matcher.classificationHints(voting, matched, byId);
    }
    return rescorer.rescore(fileId, votes, actor);
  }

  /**
   * After a rule was switched on or off, renamed, or (with the ids gathered before) deleted: the
   * labels of every capture it matched are rewritten, and (unless only its name changed) their
   * device types re-scored, by a background job once the caller's transaction commits (#1377).
   */
  @Transactional(propagation = Propagation.MANDATORY)
  public void refreshLabels(List<UUID> fileIds, boolean votesChanged) {
    for (UUID f : fileIds) queue(f, votesChanged ? FollowUp.RESCORE : FollowUp.RELABEL);
  }

  public List<UUID> filesMatchedBy(UUID ruleId) {
    return ruleSync.filesMatchedBy(ruleId);
  }

  // ── helpers ──────────────────────────────────────────────────────────────────

  /** The enabled rules that apply to one capture: global, its own, and its networks' (#925). */
  private List<DetectionRuleEntity> enabledRules(UUID fileId) {
    List<DetectionRuleEntity> out =
        new ArrayList<>(ruleRepository.findByScopeAndEnabledTrueOrderByNameAsc(DetectionRuleEntity.Scope.GLOBAL));
    out.addAll(ruleRepository.findByScopeAndFileIdAndEnabledTrueOrderByNameAsc(DetectionRuleEntity.Scope.CAPTURE, fileId));
    for (var snap : snapshotRepository.findByFileId(fileId)) {
      out.addAll(
          ruleRepository.findByScopeAndNetworkIdAndEnabledTrueOrderByNameAsc(
              DetectionRuleEntity.Scope.NETWORK, snap.getNetwork().getId()));
    }
    return out;
  }

  /**
   * A capture joined a network: check the network's enabled rules on it now (#925 phase 3), in
   * its own transaction. Called after the membership change committed.
   */
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public void onJoinedNetwork(UUID networkId, UUID fileId) {
    FileEntity file = fileRepository.findById(fileId).orElse(null);
    if (file == null || file.getStatus() != FileEntity.FileStatus.COMPLETED) return;
    List<DetectionRuleEntity> rules =
        ruleRepository.findByScopeAndNetworkIdAndEnabledTrueOrderByNameAsc(DetectionRuleEntity.Scope.NETWORK, networkId);
    if (rules.isEmpty()) return;
    ruleSync.lockFile(fileId);
    check(file, rules, com.tracepcap.config.security.CurrentActor.SYSTEM);
  }

  /**
   * Viewing a capture in a network it isn't part of (#925 phase 3): nothing checks that network's
   * rules on it otherwise, so they're checked on demand, in their own transaction, and only those
   * not yet checked at their current version. Members keep the usual model (out of date until
   * re-applied).
   */
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public void ensureCheckedForViewing(UUID networkId, UUID fileId) {
    if (snapshotRepository.findByNetworkIdAndFileId(networkId, fileId).isPresent()) return;
    List<DetectionRuleEntity> rules =
        ruleRepository.findByScopeAndNetworkIdAndEnabledTrueOrderByNameAsc(DetectionRuleEntity.Scope.NETWORK, networkId);
    if (rules.isEmpty() || staleRules(rules, ruleSync.evaluationsForFile(fileId)).isEmpty()) return;
    FileEntity file = fileRepository.findById(fileId).orElse(null);
    if (file == null || file.getStatus() != FileEntity.FileStatus.COMPLETED) return;
    ruleSync.lockFile(fileId);
    List<DetectionRuleEntity> stale = staleRules(rules, ruleSync.evaluationsForFile(fileId)); // under the lock
    if (!stale.isEmpty()) check(file, stale, com.tracepcap.config.security.CurrentActor.SYSTEM);
  }

  /** A capture left a network: drop that network's rule results for it (#925 phase 3). */
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public void onLeftNetwork(UUID networkId, UUID fileId) {
    if (snapshotRepository.findByNetworkIdAndFileId(networkId, fileId).isPresent()) return; // still in it
    List<UUID> ruleIds =
        ruleRepository.findByScopeAndNetworkId(DetectionRuleEntity.Scope.NETWORK, networkId).stream()
            .map(DetectionRuleEntity::getId)
            .toList();
    if (ruleIds.isEmpty()) return;
    ruleSync.lockFile(fileId);
    ruleSync.removeResults(fileId, ruleIds);
  }

  /** The enabled global rules, and each capture's own, loaded once for an install-wide pass. */
  private record RulesByFile(List<DetectionRuleEntity> global, Map<UUID, List<DetectionRuleEntity>> capture) {
    List<DetectionRuleEntity> forFile(UUID fileId) {
      List<DetectionRuleEntity> own = capture.get(fileId);
      if (own == null) return global;
      List<DetectionRuleEntity> out = new ArrayList<>(global);
      out.addAll(own);
      return out;
    }
  }

  private RulesByFile rulesByFile() {
    // Each capture's own rules, plus the rules of every network it's in (#925 phase 3).
    Map<UUID, List<DetectionRuleEntity>> capture = new java.util.HashMap<>();
    for (DetectionRuleEntity r : ruleRepository.findByScopeAndEnabledTrue(DetectionRuleEntity.Scope.CAPTURE)) {
      capture.computeIfAbsent(r.getFileId(), k -> new ArrayList<>()).add(r);
    }
    Map<UUID, List<DetectionRuleEntity>> byNetwork = new java.util.HashMap<>();
    for (DetectionRuleEntity r : ruleRepository.findByScopeAndEnabledTrue(DetectionRuleEntity.Scope.NETWORK)) {
      byNetwork.computeIfAbsent(r.getNetworkId(), k -> new ArrayList<>()).add(r);
    }
    if (!byNetwork.isEmpty()) {
      for (Object[] m : snapshotRepository.findAllMemberships()) {
        List<DetectionRuleEntity> rules = byNetwork.get((UUID) m[0]);
        if (rules != null) capture.computeIfAbsent((UUID) m[1], k -> new ArrayList<>()).addAll(rules);
      }
    }
    return new RulesByFile(
        ruleRepository.findByScopeAndEnabledTrueOrderByNameAsc(DetectionRuleEntity.Scope.GLOBAL), capture);
  }

  static List<DetectionRuleEntity> staleRules(List<DetectionRuleEntity> rules, Map<UUID, Evaluation> evals) {
    List<DetectionRuleEntity> out = new ArrayList<>();
    for (DetectionRuleEntity r : rules) {
      Evaluation e = evals.get(r.getId());
      if (e == null || e.ruleVersion() < r.getVersion()) out.add(r);
    }
    return out;
  }

  static List<DetectionRuleEntity> uncheckableRules(List<DetectionRuleEntity> rules, Map<UUID, Evaluation> evals) {
    List<DetectionRuleEntity> out = new ArrayList<>();
    for (DetectionRuleEntity r : rules) {
      Evaluation e = evals.get(r.getId());
      if (e != null && e.ruleVersion() == r.getVersion() && "UNCHECKABLE".equals(e.result())) out.add(r);
    }
    return out;
  }

  /** The capture's conversations, in the shape the matcher reads. */
  /** The labels and the rule-named protocols (#358), from the matches and the enabled rules. */
  private void rewriteLabels(UUID fileId) {
    labelStore.replaceForFile(fileId, ruleSync.labelsForFile(fileId));
    labelStore.replaceProtocolNames(fileId, ruleSync.protocolNamesForFile(fileId));
  }

  List<ConversationInfo> conversations(UUID fileId) {
    // A rule's "app" matches what nDPI saw, not a name a rule gave (#358).
    Map<UUID, String> ndpi = labelStore.ndpiNamesForFile(fileId);
    List<ConversationInfo> out = new ArrayList<>();
    for (ConversationLookup.ConversationFacts f : conversationLookup.conversationFacts(fileId)) {
      ConversationInfo c = new ConversationInfo();
      c.setEntityId(f.id());
      c.setSrcIp(f.flow().srcIp());
      c.setSrcPort(f.flow().srcPort());
      c.setDstIp(f.flow().dstIp());
      c.setDstPort(f.flow().dstPort());
      c.setProtocol(f.flow().protocol());
      c.setTransport(f.flow().transport());
      c.setHostname(f.tls().hostname());
      c.setJa3Client(f.tls().ja3Client());
      c.setJa3Server(f.tls().ja3Server());
      c.setAppName(ndpi.containsKey(f.id()) ? ndpi.get(f.id()) : f.findings().appName());
      out.add(c);
    }
    return out;
  }
}
