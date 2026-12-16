package com.tracepcap.extraction.service.scan;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * Runs every enabled {@link FileScanner} over an extracted file and keeps the strongest verdict
 * (#1488): any {@code malicious} wins; otherwise a {@code clean} opinion from a scanner that looked;
 * otherwise no verdict (nothing was configured, or every backend was unreachable).
 *
 * <p>Scanners run in {@code @Order}: the hash list first (free and authoritative), so a known-malware
 * hash short-circuits the costlier content scans. Scanners fail open individually, so one being down
 * never loses another's verdict and never blocks the file from being stored.
 *
 * <p>{@link #signature()} names the scanner setup in use, stored with each verdict ({@code
 * scanned_with}); the backfill rescans stored files whose signature isn't the current one.
 */
@Slf4j
@Service
public class FileScanService {

  /** The signature when no scanner is on: every stored file is then simply unscanned. */
  public static final String NONE = "none";

  /** How long a computed signature is reused: ClamAV's is a network round trip. */
  private static final long SIGNATURE_TTL_MS = 30_000;

  private final List<FileScanner> scanners;
  private final java.util.function.LongSupplier clock;

  private volatile Optional<String> cachedSignature = Optional.empty();
  private volatile long cachedAt = Long.MIN_VALUE;

  @Autowired
  public FileScanService(List<FileScanner> scanners) {
    this(scanners, System::currentTimeMillis);
  }

  FileScanService(List<FileScanner> scanners, java.util.function.LongSupplier clock) {
    this.scanners = scanners;
    this.clock = clock;
  }

  /**
   * A combined verdict and whether it's final. {@code complete} is false when an enabled scanner
   * failed to answer (and nothing found malware), so the file should be scanned again later.
   */
  public record ScanOutcome(ScanResult result, boolean complete) {}

  /** Whether every enabled scanner can take another file now (none is out of its rate budget). */
  public boolean ready() {
    return scanners.stream().filter(FileScanner::enabled).allMatch(FileScanner::ready);
  }

  /** True when at least one scanner is configured on. */
  public boolean anyEnabled() {
    return scanners.stream().anyMatch(FileScanner::enabled);
  }

  /** The combined verdict for one file; {@link ScanResult#unknown()} when none formed an opinion. */
  public ScanResult scan(String sha256, byte[] data) {
    return scanAll(sha256, data).result();
  }

  /** The combined verdict for one file, and whether every enabled scanner answered. */
  public ScanOutcome scanAll(String sha256, byte[] data) {
    ScanResult best = ScanResult.unknown();
    boolean complete = true;
    for (FileScanner scanner : scanners) {
      if (!scanner.enabled()) continue;
      ScanResult r;
      try {
        r = scanner.scan(sha256, data);
      } catch (RuntimeException e) {
        // A scanner must fail open; guard here too so a bug in one never aborts extraction.
        log.warn("File scan: {} threw ({}); ignoring", scanner.name(), e.toString());
        complete = false;
        continue;
      }
      if (r == null || r.failed()) {
        complete = false;
        continue;
      }
      // Authoritative: the first malicious verdict is final, whatever the later scanners would say.
      if (r.isMalicious()) return new ScanOutcome(r, true);
      if (r.hasOpinion()) best = r; // a clean opinion, kept only if nothing stronger follows
    }
    return new ScanOutcome(best, complete);
  }

  /**
   * The scanner setup in use, as a 64-char hex digest of each enabled scanner's fingerprint (or
   * {@link #NONE} when none is on). Empty when a scanner can't say right now (clamd unreachable):
   * callers then leave files to be scanned later rather than record a setup they can't name.
   */
  public Optional<String> signature() {
    long now = clock.getAsLong();
    if (cachedAt != Long.MIN_VALUE && now - cachedAt < SIGNATURE_TTL_MS) return cachedSignature;
    Optional<String> computed = computeSignature();
    cachedSignature = computed;
    cachedAt = now;
    return computed;
  }

  private Optional<String> computeSignature() {
    StringBuilder parts = new StringBuilder();
    for (FileScanner scanner : scanners) {
      if (!scanner.enabled()) continue;
      String fp;
      try {
        fp = scanner.fingerprint();
      } catch (RuntimeException e) {
        log.warn("File scan: {} couldn't give its fingerprint ({})", scanner.name(), e.toString());
        return Optional.empty();
      }
      if (fp == null) return Optional.empty();
      parts.append(scanner.name()).append('=').append(fp).append('\n');
    }
    if (parts.isEmpty()) return Optional.of(NONE);
    return Optional.of(sha256Hex(parts.toString()));
  }

  private static String sha256Hex(String s) {
    try {
      return HexFormat.of()
          .formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }
}
