package com.tracepcap.extraction.service.scan;

import com.tracepcap.common.db.ClusterLock;
import com.tracepcap.extraction.entity.ExtractedFileEntity;
import com.tracepcap.extraction.repository.ExtractedFileRepository;
import com.tracepcap.file.service.StorageService;
import java.io.InputStream;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.data.domain.PageRequest;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Rescans files extracted before the current scanner setup (#1488). Each stored file records the
 * setup that judged it ({@code scanned_with}, {@link FileScanService#signature()}); this sweep
 * finds the files whose setup isn't the current one and scans them again from storage. So turning a
 * scanner on, loading a new hash list or new YARA rules, or clamd picking up new signatures all
 * reach every capture already uploaded, not just the next one.
 *
 * <p>It never loses a verdict to an outage: when the current setup can't be named (clamd
 * unreachable) it waits, and a file an enabled scanner couldn't answer for keeps its verdict and is
 * retried on the next run. A file no scanner can judge (a size-limit skip, nothing stored) is just
 * marked. With every scanner off, verdicts left by a scanner since turned off are cleared in one
 * statement, with no bytes read.
 *
 * <p>Runs on one instance at a time (#381), in small batches with a cap per run, so a large backlog
 * is worked through over several runs rather than all at once.
 */
@Slf4j
@Service
public class FileScanBackfill {

  /** The smallest UUID in Postgres's (byte-wise) order: the keyset's start. */
  private static final UUID FIRST = new UUID(0L, 0L);

  private final ExtractedFileRepository repository;
  private final FileScanService scans;
  private final StorageService storage;
  private final TransactionTemplate tx;

  /** One instance at a time (#381). Tests that build this by hand call sweep() directly. */
  @Autowired private ClusterLock clusterLock;

  @Value("${tracepcap.scan.backfill.batch-size:50}")
  int batchSize = 50;

  @Value("${tracepcap.scan.backfill.max-files-per-run:500}")
  int maxFilesPerRun = 500;

  public FileScanBackfill(
      ExtractedFileRepository repository,
      FileScanService scans,
      StorageService storage,
      TransactionTemplate tx) {
    this.repository = repository;
    this.scans = scans;
    this.storage = storage;
    this.tx = tx;
  }

  /** What one run did, for the log and the tests. */
  public record Run(int rescanned, int malicious, int retryLater, int marked, int cleared) {
    static final Run NOTHING = new Run(0, 0, 0, 0, 0);
  }

  @Scheduled(
      initialDelayString = "${tracepcap.scan.backfill.initial-delay-ms:60000}",
      fixedDelayString = "${tracepcap.scan.backfill.interval-ms:120000}")
  public void scheduledSweep() {
    clusterLock.runAlone("file-scan-backfill", this::sweep);
  }

  public Run sweep() {
    Optional<String> current = scans.signature();
    if (current.isEmpty()) {
      log.debug("File scan backfill: a scanner can't name its setup right now; waiting");
      return Run.NOTHING;
    }
    String signature = current.get();
    if (FileScanService.NONE.equals(signature)) {
      Integer cleared = tx.execute(s -> repository.markAllScannedWith(signature));
      int n = cleared == null ? 0 : cleared;
      if (n > 0) log.info("File scan backfill: no scanner is on; {} file(s) marked unscanned", n);
      return new Run(0, 0, 0, 0, n);
    }

    int rescanned = 0, malicious = 0, retry = 0, marked = 0, seen = 0;
    UUID after = FIRST;
    while (seen < maxFilesPerRun) {
      int page = Math.min(batchSize, maxFilesPerRun - seen);
      List<ExtractedFileEntity> batch =
          repository.findNotScannedWith(signature, after, PageRequest.of(0, page));
      if (batch.isEmpty()) break;
      for (ExtractedFileEntity e : batch) {
        if (!scans.ready()) {
          // A rate-limited scanner is out of budget: stop here, the rest waits for the next run.
          log.debug("File scan backfill: a scanner is out of its rate budget; resuming next run");
          return finish(rescanned, malicious, retry, marked, seen);
        }
        after = e.getId();
        seen++;
        if (e.getSkippedReason() != null || e.getMinioPath() == null) {
          // Nothing stored to scan: record that this setup has seen it, verdict untouched.
          e.setScannedWith(signature);
          repository.save(e);
          marked++;
          continue;
        }
        byte[] data;
        try (InputStream in = storage.downloadFile(e.getMinioPath())) {
          data = in.readAllBytes();
        } catch (Exception ex) {
          log.warn("File scan backfill: couldn't read {} from storage ({}); retrying later",
              e.getMinioPath(), ex.getMessage());
          retry++;
          continue;
        }
        FileScanService.ScanOutcome outcome = scans.scanAll(e.getSha256(), data);
        if (!outcome.complete()) {
          retry++; // a scanner couldn't answer: keep the old verdict, try again next run
          continue;
        }
        ScanResult r = outcome.result();
        e.setScanVerdict(r.verdict());
        e.setScanDetail(r.storedDetail());
        e.setScannedWith(signature);
        repository.save(e);
        rescanned++;
        if (r.isMalicious()) {
          malicious++;
          log.warn("File scan backfill: {} (sha256={}) flagged on rescan: {}",
              e.getFilename(), e.getSha256(), r.detail());
        }
      }
    }
    return finish(rescanned, malicious, retry, marked, seen);
  }

  private Run finish(int rescanned, int malicious, int retry, int marked, int seen) {
    if (seen > 0) {
      log.info("File scan backfill: rescanned {} file(s), {} flagged malicious, {} to retry, {} with"
              + " nothing stored", rescanned, malicious, retry, marked);
    }
    return new Run(rescanned, malicious, retry, marked, 0);
  }
}
