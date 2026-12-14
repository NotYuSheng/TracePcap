package com.tracepcap.extraction.service.scan;

import java.util.List;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

/**
 * Runs every enabled {@link FileScanner} over an extracted file and keeps the strongest verdict
 * (#1488): any {@code malicious} wins; otherwise a {@code clean} opinion from a scanner that looked;
 * otherwise {@link ScanResult#unknown()} (nothing was configured, or every backend was unreachable).
 *
 * <p>Scanners run in {@code @Order}: the hash list first (free and authoritative), so a known-malware hash short-
 * circuits the costlier content scan. Scanners fail open individually, so one being down never loses
 * another's verdict and never blocks the file from being stored.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class FileScanService {

  private final List<FileScanner> scanners;

  /** True when at least one scanner is configured on — used only for logging/diagnostics. */
  public boolean anyEnabled() {
    return scanners.stream().anyMatch(FileScanner::enabled);
  }

  /**
   * The combined verdict for one file. Returns {@link ScanResult#unknown()} when no enabled scanner
   * formed an opinion; the caller stores a null verdict in that case.
   */
  public ScanResult scan(String sha256, byte[] data) {
    ScanResult best = ScanResult.unknown();
    for (FileScanner scanner : scanners) {
      if (!scanner.enabled()) continue;
      ScanResult r;
      try {
        r = scanner.scan(sha256, data);
      } catch (RuntimeException e) {
        // A scanner must fail open; guard here too so a bug in one never aborts extraction.
        log.warn("File scan: {} threw ({}); ignoring", scanner.name(), e.toString());
        continue;
      }
      if (r == null || !r.hasOpinion()) continue;
      if (r.isMalicious()) return r; // authoritative: stop at the first malicious verdict
      best = r; // a clean opinion, kept only if nothing stronger follows
    }
    return best;
  }
}
