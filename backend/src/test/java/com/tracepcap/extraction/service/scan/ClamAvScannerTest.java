package com.tracepcap.extraction.service.scan;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.DataInputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class ClamAvScannerTest {

  /**
   * A one-shot fake clamd: accepts a connection, drains the INSTREAM frames until the zero-length
   * terminator, then writes the given reply. Returns the port it's listening on.
   */
  private static int fakeClamd(String reply) throws IOException {
    ServerSocket server = new ServerSocket(0);
    Thread t = new Thread(() -> {
      try (ServerSocket s = server; Socket conn = s.accept()) {
        DataInputStream in = new DataInputStream(conn.getInputStream());
        // "zINSTREAM\0"
        int b;
        while ((b = in.read()) != -1 && b != 0) { /* command bytes */ }
        // chunks: 4-byte length prefix, then that many bytes; zero-length ends it.
        while (true) {
          int len = in.readInt();
          if (len == 0) break;
          in.skipBytes(len);
        }
        OutputStream out = conn.getOutputStream();
        out.write(reply.getBytes(StandardCharsets.US_ASCII));
        out.write(0);
        out.flush();
      } catch (IOException ignored) {
        // test teardown
      }
    });
    t.setDaemon(true);
    t.start();
    return server.getLocalPort();
  }

  @Test
  void aFoundReply_isMalicious_withTheSignatureNamed() throws IOException {
    int port = fakeClamd("stream: Eicar-Test-Signature FOUND");
    var scanner = new ClamAvScanner(true, "127.0.0.1", port, 2000);
    ScanResult r = scanner.scan("sha", "x5O!P%@AP".getBytes(StandardCharsets.US_ASCII));
    assertThat(r.isMalicious()).isTrue();
    assertThat(r.detail()).isEqualTo("ClamAV: Eicar-Test-Signature");
  }

  @Test
  void anOkReply_isClean() throws IOException {
    int port = fakeClamd("stream: OK");
    var scanner = new ClamAvScanner(true, "127.0.0.1", port, 2000);
    assertThat(scanner.scan("sha", new byte[] {1, 2, 3}).verdict()).isEqualTo(ScanResult.CLEAN);
  }

  @Test
  void disabled_scansNothing() {
    var scanner = new ClamAvScanner(false, "127.0.0.1", 1, 2000);
    assertThat(scanner.enabled()).isFalse();
    assertThat(scanner.scan("sha", new byte[] {1}).hasOpinion()).isFalse();
  }

  @Test
  void unreachableDaemon_failsOpen_notFatal() {
    // Nothing listening on this port: must return unknown, not throw.
    var scanner = new ClamAvScanner(true, "127.0.0.1", 9, 300);
    assertThat(scanner.scan("sha", new byte[] {1, 2, 3}).hasOpinion()).isFalse();
  }

  @Test
  void anEmptyFile_isNotScanned() {
    var scanner = new ClamAvScanner(true, "127.0.0.1", 1, 2000);
    assertThat(scanner.scan("sha", new byte[0]).hasOpinion()).isFalse();
  }
}
