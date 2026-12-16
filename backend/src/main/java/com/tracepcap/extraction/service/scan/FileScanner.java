package com.tracepcap.extraction.service.scan;

/**
 * A single way of judging an extracted file's bytes (#1488): the offline hash list, a ClamAV
 * daemon, operator-supplied YARA rules, later an opt-in VirusTotal lookup. {@link FileScanService} runs every enabled
 * scanner and keeps the strongest verdict. A scanner must never throw and never block extraction —
 * when its backend is unreachable it returns {@link ScanResult#unknown()} (fail-open), and when it
 * deliberately passes on a file (empty, too large) {@link ScanResult#skipped()}.
 */
public interface FileScanner {

  /** A short name for logs ({@code "hash-list"}, {@code "clamav"}). */
  String name();

  /** Whether this scanner is configured on; an off scanner is skipped and never logged per file. */
  boolean enabled();

  /**
   * Judge the bytes of one extracted file. {@code sha256} is already computed (the hash list needs
   * only it; a content scanner uses {@code data}). Implementations catch their own failures and
   * return {@link ScanResult#unknown()} rather than throwing.
   */
  ScanResult scan(String sha256, byte[] data);

  /**
   * What this scanner is judging with right now — its list, its rules, its engine and signature
   * version — as a short string that changes whenever its verdicts could. The backfill rescans a
   * stored file when the combined fingerprint changes. Null when it can't be told at the moment
   * (ClamAV's daemon unreachable); the backfill then waits rather than guess.
   */
  String fingerprint();

  /**
   * Whether it can take another file right now. A rate-limited lookup (VirusTotal's free tier) says
   * no once its budget is spent; the backfill then stops its run rather than read and rescan files
   * only to be told to wait. Local scanners are always ready.
   */
  default boolean ready() {
    return true;
  }
}
