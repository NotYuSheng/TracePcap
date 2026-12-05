package com.tracepcap.hostlog.service;

import com.tracepcap.common.net.TsharkFields;
import com.tracepcap.analysis.spi.HostServiceLogExtractor;
import com.tracepcap.analysis.spi.HostServiceLogResult;
import com.tracepcap.analysis.spi.ServiceLogRoles;
import com.tracepcap.hostlog.entity.HttpEndpointLogEntity;
import com.tracepcap.hostlog.repository.HttpEndpointLogRepository;
import com.tracepcap.file.entity.FileEntity;
import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

/**
 * Extracts the HTTP/TLS facts behind web/API-server detection: runs the tshark passes, tallies
 * per-server observations, and logs the cleartext HTTP endpoints served (#362 follow-up) — the
 * web/API counterpart of {@code DnsQueryLogExtractor}.
 *
 * <p>Two read-only tshark passes:
 *
 * <ul>
 *   <li><b>HTTP</b> ({@code http.response}): aggregates per {@code (serverIp, method, path)} into
 *       {@link HttpEndpointLogEntity} rows — request count, status-class counts (2xx/3xx vs 4xx vs
 *       5xx), representative content type and {@code Server} header software.
 *   <li><b>TLS</b> ({@code tls.handshake.type==2}, ServerHello): records every port each IP
 *       completed a TLS handshake on, so HTTPS-only servers are still classified as web servers
 *       (their endpoints are encrypted, but their TLS metadata is surfaced at read time from the
 *       existing conversation TLS fields).
 * </ul>
 *
 * <p><b>Extraction only — the role judgment lives in {@link WebServerRoleScanner}.</b> This class
 * used to decide "api" vs "web" vs "tls" inline; that decision is a Scan-stage conclusion drawn
 * from these facts, not itself an observation, so it moved out (#512 criterion 8, #496). This class
 * still calls the scanner from {@link #extractAndPersist} to fill {@link
 * com.tracepcap.analysis.spi.HostServiceLogResult#roleByServerIp}, since {@link
 * com.tracepcap.analysis.spi.HostServiceLogExtractor}'s contract is one method returning both the
 * persisted facts' side effects and the role verdict — but the judgment logic itself, and its
 * tests, now live with the scanner. Degrades gracefully and never throws.
 *
 * <p>Note: HTTP endpoint/Server-header data is only visible for <b>cleartext HTTP/1.x</b> — HTTPS
 * request contents are encrypted.
 */
@Slf4j
@Service
public class WebServerLogExtractor implements HostServiceLogExtractor {

  private static final String ROLE_WEB = ServiceLogRoles.WEB;

  private static final int PATH_MAX_LENGTH = 2048;

  private final HttpEndpointLogRepository httpEndpointLogRepository;

  /**
   * A transaction of its own for the write (#1388): inside the analysis's, a failed insert aborted
   * it and the catch below couldn't undo that, so the whole analysis was lost to an optional log.
   * Null in unit tests, which write in the caller's.
   */
  private final org.springframework.transaction.support.TransactionTemplate ownTx;

  private static org.springframework.transaction.support.TransactionTemplate requiresNew(
      org.springframework.transaction.PlatformTransactionManager tm) {
    var tx = new org.springframework.transaction.support.TransactionTemplate(tm);
    tx.setPropagationBehavior(org.springframework.transaction.TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    return tx;
  }

  private void write(Runnable save) {
    if (ownTx == null) save.run();
    else ownTx.executeWithoutResult(s -> save.run());
  }

  public WebServerLogExtractor(HttpEndpointLogRepository httpEndpointLogRepository) {
    this(httpEndpointLogRepository, null);
  }

  @org.springframework.beans.factory.annotation.Autowired
  public WebServerLogExtractor(
      HttpEndpointLogRepository httpEndpointLogRepository,
      org.springframework.transaction.PlatformTransactionManager transactionManager) {
    this.httpEndpointLogRepository = httpEndpointLogRepository;
    this.ownTx = transactionManager == null ? null : requiresNew(transactionManager);
  }

  @Override
  public String role() {
    return ROLE_WEB;
  }

  /** Mutable accumulator for one (serverIp, method, path) endpoint. */
  static final class EndpointAgg {
    int requestCount;
    int successCount;
    int clientErrorCount;
    int serverErrorCount;
    final Map<Integer, Integer> statusCounts = new LinkedHashMap<>();
    String contentType; // representative (first seen)
    String serverSoftware; // first Server header seen for this endpoint's server
    Long requestFrame; // frame.number of the first request (for "view packet" links)
    Long responseFrame; // frame.number of the first response
  }

  /**
   * Per-server observation tallies. Read by {@link WebServerRoleScanner#assignRoles} to make the
   * api/web decision, and at read time for the enumeration-suspicion check — this class only
   * populates it from what tshark reported.
   */
  static final class WebServerStats {
    int totalResponses;
    int jsonResponses;
    int htmlResponses;
    boolean hasApiPath;
    boolean hasWriteVerb;
  }

  @Override
  public HostServiceLogResult extractAndPersist(FileEntity file, File pcap) {
    Map<String, EndpointAgg> endpoints = new LinkedHashMap<>(); // key: serverIp|method|path
    Map<String, WebServerStats> serverStats = new LinkedHashMap<>();
    // Every port each IP completed a TLS ServerHello on — unfiltered. Which of those ports mean
    // "web" is a judgment, not an observation, so that filtering happens in the scanner, not here.
    Map<String, Set<Integer>> tlsHandshakePortsByIp = new LinkedHashMap<>();

    // HTTP pass — requests carry the method, responses carry the status/content-type/Server header;
    // tshark surfaces the request URI on the response but not the method, so we correlate request →
    // response per TCP stream (FIFO, valid for HTTP/1.x ordering).
    // Fields: 0 tcp.stream 1 ip.src 2 ip.dst 3 method 4 uri 5 status 6 content_type 7 server
    //   8 frame.number
    Map<String, Deque<String[]>> pendingByStream = new HashMap<>();
    runPass(
        pcap,
        "http",
        new String[] {
          "tcp.stream", "ip.src", "ip.dst", "http.request.method", "http.request.uri",
          "http.response.code", "http.content_type", "http.server", "frame.number"
        },
        f -> parseHttpFrame(f, endpoints, serverStats, pendingByStream));

    // TLS pass — ServerHello source IP:port is the TLS server. Records the raw (ip, port)
    // observation; the scanner decides which ports count as web evidence (#496 AC #3).
    runPass(
        pcap,
        "tls.handshake.type==2",
        new String[] {"ip.src", "tcp.srcport"},
        f -> {
          String ip = trimToNull(f[0]);
          Integer port = f.length > 1 ? parseIntOrNull(firstValue(f[1])) : null;
          if (ip != null && port != null) {
            tlsHandshakePortsByIp.computeIfAbsent(ip, k -> new LinkedHashSet<>()).add(port);
          }
        });

    persist(file, endpoints);

    Map<String, String> roleByServerIp =
        WebServerRoleScanner.assignRoles(serverStats, tlsHandshakePortsByIp);

    // Web-facing only, matching what the log line has always meant: before this class stopped
    // filtering by port itself, tlsServers only ever held IPs with a ServerHello on a web-facing
    // port. Counting tlsHandshakePortsByIp directly here would silently fold in TLS on unrelated
    // ports (SIP-TLS, IMAPS, ...), which carry no web evidence at all — a log-only regression code
    // review caught, since no test asserts on this line's wording.
    long webFacingTlsServers =
        tlsHandshakePortsByIp.values().stream()
            .filter(ports -> ports.stream().anyMatch(WebServerRoleScanner::isWebFacingTlsPort))
            .count();

    log.info(
        "HTTP endpoint log: {} endpoint row(s) across {} HTTP server(s); {} TLS server(s)",
        endpoints.size(),
        serverStats.size(),
        webFacingTlsServers);
    // Web suspicion (4xx enumeration) is computed at read time from the persisted rows.
    return new HostServiceLogResult(roleByServerIp, List.of());
  }

  private void persist(FileEntity file, Map<String, EndpointAgg> endpoints) {
    List<HttpEndpointLogEntity> rows = new ArrayList<>(endpoints.size());
    for (Map.Entry<String, EndpointAgg> e : endpoints.entrySet()) {
      String[] key = e.getKey().split("\\|", 3);
      EndpointAgg agg = e.getValue();
      rows.add(
          HttpEndpointLogEntity.builder()
              .file(file)
              .serverIp(key[0])
              .method(key[1].isEmpty() ? null : key[1])
              .path(key[2])
              .requestCount(agg.requestCount)
              .successCount(agg.successCount)
              .clientErrorCount(agg.clientErrorCount)
              .serverErrorCount(agg.serverErrorCount)
              .topStatus(topStatus(agg.statusCounts))
              .contentType(agg.contentType)
              .serverSoftware(agg.serverSoftware)
              .requestFrame(agg.requestFrame)
              .responseFrame(agg.responseFrame)
              .build());
    }
    if (!rows.isEmpty()) {
      try {
        write(() -> httpEndpointLogRepository.saveAll(rows));
      } catch (Exception ex) {
        log.warn("Failed to persist {} HTTP endpoint row(s): {}", rows.size(), ex.getMessage());
      }
    }
  }

  // ── Row parsing ─────────────────────────────────────────────────────────────

  /**
   * Processes one HTTP frame (request or response). Requests are queued per stream so the matching
   * response can recover the method+path; responses are bucketed by status class into endpoint rows.
   */
  static void parseHttpFrame(
      String[] f,
      Map<String, EndpointAgg> endpoints,
      Map<String, WebServerStats> serverStats,
      Map<String, Deque<String[]>> pendingByStream) {
    if (f.length < 8) return;
    String stream = f[0];
    String method = upperOrNull(firstValue(f[3]));
    String uri = trimToNull(f[4]); // not firstValue — a request URI may legitimately contain ','
    Integer status = parseIntOrNull(firstValue(f[5]));

    if (method != null && uri != null) {
      // Request frame — the server is the destination.
      String server = trimToNull(f[2]);
      if (server == null) return;
      String path = normalisePath(uri);
      WebServerStats stats = serverStats.computeIfAbsent(server, k -> new WebServerStats());
      if (path != null && isApiPath(path)) stats.hasApiPath = true;
      if (isWriteVerb(method)) stats.hasWriteVerb = true;
      if (path != null) {
        String reqFrame = f.length > 8 ? trimToNull(f[8]) : null;
        pendingByStream
            .computeIfAbsent(stream, k -> new ArrayDeque<>())
            .addLast(new String[] {method, path, reqFrame});
      }
    } else if (status != null) {
      // Response frame — the server is the source.
      String server = trimToNull(f[1]);
      if (server == null) return;
      String contentType = normaliseContentType(firstValue(f[6]));
      String serverSoftware = trimToNull(f[7]);
      Long respFrame = parseLongOrNull(f.length > 8 ? firstValue(f[8]) : null);
      WebServerStats stats = serverStats.computeIfAbsent(server, k -> new WebServerStats());
      stats.totalResponses++;
      if (contentType != null && contentType.contains("json")) stats.jsonResponses++;
      else if (contentType != null && contentType.contains("html")) stats.htmlResponses++;

      // Recover the request's method+path+frame (FIFO within the stream); fall back to the response's
      // own request URI when unmatched.
      Deque<String[]> queue = pendingByStream.get(stream);
      String[] req = null;
      if (queue != null) {
        req = queue.pollFirst();
        if (queue.isEmpty()) pendingByStream.remove(stream); // free finished streams
      }
      String reqMethod = req != null ? req[0] : null;
      String path = req != null ? req[1] : normalisePath(uri);
      Long reqFrame = (req != null) ? parseLongOrNull(req[2]) : null;
      if (path == null) return;
      recordEndpoint(
          server, reqMethod, path, status, contentType, serverSoftware, reqFrame, respFrame, endpoints);
    }
  }

  /** Aggregates one matched request/response into its {@code (server, method, path)} endpoint row. */
  static void recordEndpoint(
      String server,
      String method,
      String path,
      int status,
      String contentType,
      String serverSoftware,
      Long requestFrame,
      Long responseFrame,
      Map<String, EndpointAgg> endpoints) {
    String key = server + "|" + (method == null ? "" : method) + "|" + path;
    EndpointAgg agg = endpoints.computeIfAbsent(key, k -> new EndpointAgg());
    agg.requestCount++;
    agg.statusCounts.merge(status, 1, Integer::sum);
    if (status >= 500) agg.serverErrorCount++;
    else if (status >= 400) agg.clientErrorCount++;
    else agg.successCount++;
    if (agg.contentType == null && contentType != null) agg.contentType = contentType;
    if (agg.serverSoftware == null && serverSoftware != null) agg.serverSoftware = serverSoftware;
    if (agg.requestFrame == null && requestFrame != null) agg.requestFrame = requestFrame;
    if (agg.responseFrame == null && responseFrame != null) agg.responseFrame = responseFrame;
  }

  // ── tshark pass plumbing ─────────────────────────────────────────────────────

  /** Runs one read-only tshark pass and feeds each non-empty output row (split on '|') to {@code rowConsumer}. */
  private void runPass(
      File pcap, String displayFilter, String[] fields, Consumer<String[]> rowConsumer) {
    List<String> cmd = new ArrayList<>();
    cmd.add("tshark");
    cmd.add("-r");
    cmd.add(pcap.getAbsolutePath());
    cmd.add("-Y");
    cmd.add(displayFilter);
    cmd.add("-T");
    cmd.add("fields");
    cmd.add("-E");
    cmd.add("separator=|");
    // IPv6 packets carry their addresses in ipv6.*: ask for both, and fold them back (#1357).
    cmd.addAll(TsharkFields.args(TsharkFields.withIpv6(fields)));
    ProcessBuilder pb = new ProcessBuilder(cmd);

    Process process = null;
    ExecutorService ioExecutor = null;
    try {
      process = pb.start();
      final Process proc = process;
      // Two drains: stdout for rows, stderr kept (bounded) so a non-zero exit says *why* — it was
      // discarded before, which left a CI-only "exited with code 3" undiagnosable (#871).
      ioExecutor = Executors.newFixedThreadPool(2);
      Future<String> stderrTask = ioExecutor.submit(() -> drainBounded(proc.getErrorStream()));
      Future<?> stdoutTask =
          ioExecutor.submit(
              () -> {
                try (BufferedReader reader =
                    new BufferedReader(
                        new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                  String line;
                  while ((line = reader.readLine()) != null) {
                    if (!line.isEmpty()) {
                      rowConsumer.accept(TsharkFields.fold(line.split("\\|", -1), fields));
                    }
                  }
                } catch (Exception ignored) {
                  // best-effort
                }
              });

      boolean finished = process.waitFor(2, TimeUnit.MINUTES);
      if (!finished) {
        log.warn("Web server extraction ({}) timed out; using partial results", displayFilter);
      } else {
        int exit = process.exitValue();
        if (exit != 0) {
          log.warn(
              "Web server extraction: tshark exited with code {} for filter {}: {}",
              exit,
              displayFilter,
              stderrOf(stderrTask));
        }
        try {
          stdoutTask.get(2, TimeUnit.MINUTES);
        } catch (Exception e) {
          log.warn("Web server extraction: stdout drain incomplete; results may be partial");
        }
      }
    } catch (InterruptedException e) {
      log.warn("Web server extraction interrupted");
      Thread.currentThread().interrupt();
    } catch (Exception e) {
      log.warn("Web server extraction failed: {}", e.getMessage());
    } finally {
      if (process != null) process.destroyForcibly();
      if (ioExecutor != null) ioExecutor.shutdownNow();
    }
  }

  private static final int STDERR_LIMIT = 2048;

  /** Reads a stream to EOF, keeping at most {@link #STDERR_LIMIT} chars (the rest is drained). */
  private static String drainBounded(java.io.InputStream in) throws java.io.IOException {
    StringBuilder kept = new StringBuilder();
    try (BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
      char[] buf = new char[1024];
      int n;
      while ((n = r.read(buf)) != -1) {
        int room = STDERR_LIMIT - kept.length();
        if (room > 0) kept.append(buf, 0, Math.min(n, room));
      }
    }
    return kept.toString().strip();
  }

  private static String stderrOf(Future<String> stderrTask) {
    try {
      String err = stderrTask.get(5, TimeUnit.SECONDS);
      return err.isEmpty() ? "(no stderr)" : err;
    } catch (Exception e) {
      return "(stderr unavailable)";
    }
  }

  // ── Field helpers ────────────────────────────────────────────────────────────

  private static boolean isApiPath(String path) {
    String p = path.toLowerCase();
    return p.startsWith("/api/")
        || p.equals("/api")
        || p.startsWith("/v1/")
        || p.startsWith("/v2/")
        || p.contains("/graphql")
        || p.startsWith("/rest/");
  }

  private static boolean isWriteVerb(String method) {
    return method.equals("PUT") || method.equals("DELETE") || method.equals("PATCH");
  }

  /** tshark may join multiple occurrences with ','; take the first non-blank token. */
  private static String firstValue(String field) {
    if (field == null) return null;
    String t = field.trim();
    if (t.isEmpty()) return null;
    int comma = t.indexOf(',');
    return comma >= 0 ? t.substring(0, comma).trim() : t;
  }

  private static String trimToNull(String raw) {
    if (raw == null) return null;
    String t = raw.trim();
    return t.isEmpty() ? null : t;
  }

  private static String upperOrNull(String raw) {
    return raw == null ? null : raw.toUpperCase();
  }

  /** Strips the query string and caps length, so endpoints aggregate by path. */
  private static String normalisePath(String raw) {
    String p = trimToNull(raw);
    if (p == null) return null;
    int q = p.indexOf('?');
    if (q >= 0) p = p.substring(0, q);
    if (p.isEmpty()) p = "/";
    if (p.length() > PATH_MAX_LENGTH) p = p.substring(0, PATH_MAX_LENGTH);
    return p;
  }

  /** Lower-cases and drops any "; charset=…" parameter. */
  private static String normaliseContentType(String raw) {
    String c = trimToNull(raw);
    if (c == null) return null;
    int semi = c.indexOf(';');
    if (semi >= 0) c = c.substring(0, semi).trim();
    return c.toLowerCase();
  }

  private static Integer parseIntOrNull(String raw) {
    if (raw == null) return null;
    try {
      return Integer.parseInt(raw.trim());
    } catch (NumberFormatException e) {
      return null;
    }
  }

  /** Parses a tshark frame.number; returns null when absent or unparseable. */
  private static Long parseLongOrNull(String raw) {
    if (raw == null) return null;
    try {
      return Long.parseLong(raw.trim());
    } catch (NumberFormatException e) {
      return null;
    }
  }

  static Integer topStatus(Map<Integer, Integer> statusCounts) {
    return statusCounts.entrySet().stream()
        .max(Map.Entry.comparingByValue())
        .map(Map.Entry::getKey)
        .orElse(null);
  }
}
