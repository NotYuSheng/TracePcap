package com.tracepcap.extraction.service.scan;

/**
 * One scanner's verdict on a file's bytes (#1488). {@code verdict} is the open label stored on the
 * extracted file ({@code "malicious"}, {@code "clean"}), and {@code detail} is a short human note
 * for it (the malware family, the ClamAV signature). A scanner that couldn't form an opinion — it's
 * disabled, or its backend was unreachable — returns {@link #unknown()} and contributes nothing.
 */
public record ScanResult(String verdict, String detail) {

  public static final String MALICIOUS = "malicious";
  public static final String CLEAN = "clean";

  private static final ScanResult UNKNOWN = new ScanResult(null, null);

  /** No opinion: the scanner is off or couldn't run. Never overrides another scanner's verdict. */
  public static ScanResult unknown() {
    return UNKNOWN;
  }

  /** The bytes are known/detected malware, with a note (a family or signature) when there is one. */
  public static ScanResult malicious(String detail) {
    return new ScanResult(MALICIOUS, detail == null || detail.isBlank() ? null : detail);
  }

  /** The scanner looked and found nothing. */
  public static ScanResult clean() {
    return new ScanResult(CLEAN, null);
  }

  public boolean isMalicious() {
    return MALICIOUS.equals(verdict);
  }

  public boolean hasOpinion() {
    return verdict != null;
  }
}
