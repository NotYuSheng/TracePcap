package com.tracepcap.extraction.spi;

import java.util.List;
import java.util.UUID;

/** The files extracted from a capture, for other modules (the knowledge layer's download answers). */
public interface ExtractedFileLookup {

  /**
   * One extracted file.
   *
   * @param method how it was found: {@code tshark_http} is a real HTTP transfer, reassembled;
   *     {@code magic_bytes} is a file signature carved from a raw stream, which can be a false hit
   * @param skipped true when it was recorded but not stored (too large, a limit hit)
   * @param sourceUrl where an HTTP download came from; null for carved files
   * @param scanVerdict the scan result for the file's bytes ({@code "malicious"}, {@code "clean"},
   *     …), or null when nothing scanned it
   * @param scanDetail a human-readable note for the verdict (the malware family, the signature), or
   *     null
   */
  record ExtractedFileFacts(
      UUID conversationId,
      String filename,
      String mimeType,
      Long size,
      String sha256,
      String method,
      boolean skipped,
      String sourceUrl,
      String scanVerdict,
      String scanDetail) {

    /** Without a source URL: unknown (a carved file, or extracted before URLs were kept). */
    public ExtractedFileFacts(
        UUID conversationId, String filename, String mimeType, Long size, String sha256,
        String method, boolean skipped) {
      this(conversationId, filename, mimeType, size, sha256, method, skipped, null, null, null);
    }

    /** With a source URL but no scan verdict. */
    public ExtractedFileFacts(
        UUID conversationId, String filename, String mimeType, Long size, String sha256,
        String method, boolean skipped, String sourceUrl) {
      this(conversationId, filename, mimeType, size, sha256, method, skipped, sourceUrl, null, null);
    }

    /** A scan flagged the file's bytes as known malware. */
    public boolean malicious() {
      return "malicious".equals(scanVerdict);
    }

    /** A transfer the protocol itself delimited, not a guess from bytes that looked like a file. */
    public boolean realTransfer() {
      return method != null && !"magic_bytes".equals(method);
    }

    /**
     * An HTTP response's body: a transfer whose direction is known, the server's file to the client.
     * SMB, email and TFTP files (#1483) may go either way (an upload, a sent email, a TFTP write), so
     * they aren't downloads.
     */
    public boolean httpDownload() {
      return "tshark_http".equals(method);
    }
  }

  List<ExtractedFileFacts> extractedFiles(UUID fileId);
}
