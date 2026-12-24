package com.tracepcap.extraction.service.scan;

import static org.assertj.core.api.Assertions.assertThat;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class VirusTotalScannerTest {

  private static final String BAD = "a".repeat(64);
  private static final String FINE = "b".repeat(64);
  private static final String NEVER_SEEN = "c".repeat(64);
  private static final String LIMITED = "d".repeat(64);

  private HttpServer server;
  private String baseUrl;
  /** What VirusTotal was asked: method, path, API key header, body length. */
  private final List<String> requests = new ArrayList<>();
  private final Map<String, int[]> calls = new ConcurrentHashMap<>();
  private final long[] now = {0};

  private static String report(int malicious, int undetected, String label) {
    return "{\"data\":{\"attributes\":{\"last_analysis_stats\":{\"malicious\":" + malicious
        + ",\"suspicious\":0,\"undetected\":" + undetected + ",\"harmless\":0},"
        + "\"popular_threat_classification\":{\"suggested_threat_label\":\"" + label + "\"}}}}";
  }

  @BeforeEach
  void start() throws IOException {
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/api/v3/files/", ex -> {
      String hash = ex.getRequestURI().getPath().substring("/api/v3/files/".length());
      byte[] body = ex.getRequestBody().readAllBytes();
      synchronized (requests) {
        requests.add(ex.getRequestMethod() + " " + hash + " key=" + ex.getRequestHeaders().getFirst("x-apikey")
            + " body=" + body.length);
      }
      calls.computeIfAbsent(hash, h -> new int[1])[0]++;
      int code;
      String out;
      if (hash.equals(BAD)) { code = 200; out = report(12, 58, "trojan.test/agent"); }
      else if (hash.equals(FINE)) { code = 200; out = report(1, 69, ""); }
      else if (hash.equals(LIMITED)) { code = 429; out = "{}"; }
      else { code = 404; out = "{\"error\":{\"code\":\"NotFoundError\"}}"; }
      byte[] bytes = out.getBytes(StandardCharsets.UTF_8);
      ex.sendResponseHeaders(code, bytes.length);
      try (OutputStream os = ex.getResponseBody()) { os.write(bytes); }
    });
    server.start();
    baseUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/api/v3";
  }

  @AfterEach
  void stop() {
    server.stop(0);
  }

  private VirusTotalScanner scanner(int perMinute, int perDay) {
    return new VirusTotalScanner(true, "test-key", 3, perMinute, perDay, baseUrl, () -> now[0]);
  }

  @Test
  void flaggedByEnoughEngines_isMalicious_withTheCountAndLabel() {
    ScanResult r = scanner(4, 500).scan(BAD.toUpperCase(), new byte[] {1, 2, 3});
    assertThat(r.isMalicious()).isTrue();
    assertThat(r.detail()).isEqualTo("VirusTotal: 12/70 engines (trojan.test/agent)");
  }

  @Test
  void onlyTheHashIsSent_neverTheBytes_withTheKey() {
    scanner(4, 500).scan(BAD, "the file's contents".getBytes(StandardCharsets.UTF_8));
    assertThat(requests).containsExactly("GET " + BAD + " key=test-key body=0");
  }

  @Test
  void belowTheThreshold_isClean() {
    assertThat(scanner(4, 500).scan(FINE, new byte[] {1}).verdict()).isEqualTo(ScanResult.CLEAN);
  }

  @Test
  void aHashVirusTotalNeverSaw_isNoOpinion_butNotAFailure() {
    ScanResult r = scanner(4, 500).scan(NEVER_SEEN, new byte[] {1});
    assertThat(r.hasOpinion()).isFalse();
    assertThat(r.failed()).isFalse();
  }

  @Test
  void answersAreCached_soAHashIsAskedOnce() {
    var s = scanner(4, 500);
    s.scan(BAD, new byte[] {1});
    s.scan(BAD, new byte[] {1});
    assertThat(calls.get(BAD)[0]).isEqualTo(1);
  }

  @Test
  void theMinuteBudget_isEnforced_andRefills() {
    var s = scanner(2, 500);
    s.scan(BAD, new byte[] {1});
    s.scan(FINE, new byte[] {1});
    assertThat(s.ready()).isFalse();
    ScanResult over = s.scan(NEVER_SEEN, new byte[] {1});
    assertThat(over.failed()).isTrue(); // left for the backfill
    assertThat(calls).doesNotContainKey(NEVER_SEEN);
    now[0] += 60_000;
    assertThat(s.ready()).isTrue();
  }

  @Test
  void theDailyBudget_isEnforced_untilTheNextDay() {
    var s = scanner(100, 1);
    s.scan(BAD, new byte[] {1});
    now[0] += 120_000;
    assertThat(s.ready()).isFalse();
    now[0] = 86_400_000L;
    assertThat(s.ready()).isTrue();
  }

  @Test
  void aRateLimitReply_pausesLookupsForAMinute_andIsRetriedLater() {
    var s = scanner(4, 500);
    ScanResult r = s.scan(LIMITED, new byte[] {1});
    assertThat(r.failed()).isTrue();
    assertThat(s.ready()).isFalse();
    now[0] += 60_001;
    assertThat(s.ready()).isTrue();
    s.scan(LIMITED, new byte[] {1});
    assertThat(calls.get(LIMITED)[0]).isEqualTo(2); // a failure isn't cached
  }

  @Test
  void withoutAKey_itIsOff_evenWhenEnabled() {
    var s = new VirusTotalScanner(true, "  ", 3, 4, 500, baseUrl, () -> now[0]);
    assertThat(s.enabled()).isFalse();
    assertThat(s.ready()).isFalse();
  }

  @Test
  void unreachable_failsOpen() {
    var s = new VirusTotalScanner(true, "k", 3, 4, 500, "http://127.0.0.1:9/api/v3", () -> now[0]);
    assertThat(s.scan(BAD, new byte[] {1}).failed()).isTrue();
  }
}
