package com.tracepcap.extraction.service.scan;

/**
 * One scanner's verdict on a file's bytes (#1488). {@code verdict} is the open label stored on the
 * extracted file ({@code "malicious"}, {@code "clean"}), and {@code detail} is a short human note
 * for it (the malware family, the ClamAV signature).
 *
 * <p>Two ways to have no verdict, which the backfill treats differently: {@link #unknown()} — the
 * scanner tried and failed (its daemon was down, it timed out), so the file is retried later and
 * keeps whatever verdict it had; and {@link #skipped()} — the scanner deliberately passed on this
 * file (empty, or too large for it), so there is nothing to retry.
 */
public record ScanResult(String verdict, String detail, boolean failed) {

  public static final String MALICIOUS = "malicious";
  public static final String CLEAN = "clean";

  private static final ScanResult UNKNOWN = new ScanResult(null, null, true);
  private static final ScanResult SKIPPED = new ScanResult(null, null, false);

  /** The scanner tried and couldn't answer: retry later. Never overrides another verdict. */
  public static ScanResult unknown() {
    return UNKNOWN;
  }

  /** The scanner deliberately passed on this file (empty, too large): nothing to retry. */
  public static ScanResult skipped() {
    return SKIPPED;
  }

  /** The bytes are known/detected malware, with a note (a family or signature) when there is one. */
  public static ScanResult malicious(String detail) {
    return new ScanResult(MALICIOUS, detail == null || detail.isBlank() ? null : detail, false);
  }

  /** The scanner looked and found nothing. */
  public static ScanResult clean() {
    return new ScanResult(CLEAN, null, false);
  }

  /** The detail as stored: the {@code scan_detail} column holds 255 characters. */
  public String storedDetail() {
    return detail == null || detail.length() <= 255 ? detail : detail.substring(0, 255);
  }

  public boolean isMalicious() {
    return MALICIOUS.equals(verdict);
  }

  public boolean hasOpinion() {
    return verdict != null;
  }
}
