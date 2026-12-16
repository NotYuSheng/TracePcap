package com.tracepcap.extraction.service.scan;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/**
 * Scans a file's bytes with a ClamAV daemon (clamd) over TCP (#1488). Optional and off by default
 * ({@code FILE_SCAN_CLAMAV_ENABLED=false}): clamd ships its signature database and virus engine in a
 * ~300 MB image, so it's run as a separate opt-in service (the {@code clamav} compose profile), not
 * bundled into the backend. When off, or when the daemon can't be reached, this scanner fails open —
 * it logs and returns {@link ScanResult#unknown()}, never blocking or failing extraction.
 *
 * <p>It speaks clamd's {@code INSTREAM} command directly (no third-party client): send {@code
 * zINSTREAM\0}, then the bytes in length-prefixed chunks, then a zero-length chunk, and read the one
 * reply line — {@code stream: OK} (clean) or {@code stream: <Signature> FOUND} (malicious). This
 * keeps the file's bytes in a socket stream, so clamd never needs filesystem access to our storage.
 */
@Slf4j
@Component
@Order(20)
public class ClamAvScanner implements FileScanner {

  /** clamd's default StreamMaxLength is 25 MB; a larger stream is refused, so don't attempt it. */
  private static final int MAX_STREAM_BYTES = 25 * 1024 * 1024;

  /** Chunk size for INSTREAM; comfortably under clamd's per-chunk cap. */
  private static final int CHUNK = 64 * 1024;

  private final boolean enabled;
  private final String host;
  private final int port;
  private final int timeoutMs;

  public ClamAvScanner(
      @Value("${tracepcap.scan.clamav.enabled:false}") boolean enabled,
      @Value("${tracepcap.scan.clamav.host:clamav}") String host,
      @Value("${tracepcap.scan.clamav.port:3310}") int port,
      @Value("${tracepcap.scan.clamav.timeout-ms:30000}") int timeoutMs) {
    this.enabled = enabled;
    this.host = host;
    this.port = port;
    this.timeoutMs = timeoutMs;
    if (enabled) {
      log.info("ClamAV scan: on, scanning extracted files via clamd at {}:{}", host, port);
    } else {
      log.info("ClamAV scan: off (set FILE_SCAN_CLAMAV_ENABLED=true and run the clamav service)");
    }
  }

  @Override
  public String name() {
    return "clamav";
  }

  @Override
  public boolean enabled() {
    return enabled;
  }

  /**
   * clamd's engine and signature-database version, e.g. {@code ClamAV 1.4.1/27480/Sat Dec 13 …}: it
   * changes when the signatures do, so files are rescanned against new signatures. Null when clamd
   * can't be reached right now.
   */
  @Override
  public String fingerprint() {
    if (!enabled) return null;
    try (Socket socket = new Socket()) {
      socket.connect(new InetSocketAddress(host, port), timeoutMs);
      socket.setSoTimeout(timeoutMs);
      try (OutputStream out = socket.getOutputStream();
          InputStream in = socket.getInputStream()) {
        out.write("zVERSION\0".getBytes(StandardCharsets.US_ASCII));
        out.flush();
        String v = readReply(in);
        return v.isEmpty() ? null : v;
      }
    } catch (IOException e) {
      log.debug("ClamAV scan: clamd at {}:{} unreachable for VERSION ({})", host, port, e.getMessage());
      return null;
    }
  }

  @Override
  public ScanResult scan(String sha256, byte[] data) {
    if (!enabled) return ScanResult.unknown();
    if (data == null || data.length == 0) return ScanResult.skipped();
    if (data.length > MAX_STREAM_BYTES) {
      log.debug("ClamAV scan: {} bytes exceeds clamd's stream limit; skipping", data.length);
      return ScanResult.skipped();
    }
    try (Socket socket = new Socket()) {
      socket.connect(new InetSocketAddress(host, port), timeoutMs);
      socket.setSoTimeout(timeoutMs);
      try (OutputStream out = socket.getOutputStream();
          InputStream in = socket.getInputStream()) {
        out.write("zINSTREAM\0".getBytes(StandardCharsets.US_ASCII));
        for (int off = 0; off < data.length; off += CHUNK) {
          int len = Math.min(CHUNK, data.length - off);
          out.write(new byte[] {
            (byte) (len >>> 24), (byte) (len >>> 16), (byte) (len >>> 8), (byte) len
          });
          out.write(data, off, len);
        }
        out.write(new byte[] {0, 0, 0, 0}); // zero-length chunk ends the stream
        out.flush();
        return interpret(readReply(in));
      }
    } catch (IOException e) {
      // Fail open: a scanner outage must not stop files being stored or lose their other verdicts.
      log.warn("ClamAV scan: clamd at {}:{} unreachable ({}); leaving this file unscanned",
          host, port, e.getMessage());
      return ScanResult.unknown();
    }
  }

  private static String readReply(InputStream in) throws IOException {
    StringBuilder sb = new StringBuilder();
    int b;
    // clamd's reply ends with a NUL (zIDSESSION framing) or the stream closing.
    while ((b = in.read()) != -1 && b != 0) sb.append((char) b);
    return sb.toString().trim();
  }

  /** {@code stream: OK} → clean; {@code stream: Eicar-Test-Signature FOUND} → malicious. */
  private ScanResult interpret(String reply) {
    if (reply.isEmpty()) return ScanResult.unknown();
    if (reply.endsWith("FOUND")) {
      String sig = reply.replaceFirst("^stream:\\s*", "").replaceFirst("\\s*FOUND$", "").trim();
      log.warn("ClamAV scan: clamd flagged a file as {}", sig);
      return ScanResult.malicious(sig.isEmpty() ? "ClamAV detection" : "ClamAV: " + sig);
    }
    if (reply.endsWith("OK")) return ScanResult.clean();
    // ERROR, or anything unexpected: don't guess a verdict from it.
    log.warn("ClamAV scan: unexpected clamd reply {}", reply);
    return ScanResult.unknown();
  }
}
