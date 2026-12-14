package com.tracepcap.extraction.service.scan;

/**
 * A single way of judging an extracted file's bytes (#1488): the offline hash list, a ClamAV
 * daemon, later YARA or an opt-in VirusTotal lookup. {@link FileScanService} runs every enabled
 * scanner and keeps the strongest verdict. A scanner must never throw and never block extraction —
 * when it's off or its backend is unreachable it returns {@link ScanResult#unknown()} (fail-open).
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
}
