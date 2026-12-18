package com.tracepcap.extraction.service.scan;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.function.LongSupplier;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/**
 * Looks a file's SHA-256 up on VirusTotal (#1488). <b>Opt-in and hash-only:</b> it's off unless
 * {@code FILE_SCAN_VIRUSTOTAL_ENABLED=true} and {@code VIRUSTOTAL_API_KEY} are both set, and it sends
 * only the hash — never the file's bytes, never anything else from the capture. It's the one scanner
 * that reaches the internet, so it stays off by default like ipinfo.io for geolocation; the other
 * scanners are fully offline.
 *
 * <p>A file counts as malicious when at least {@code VIRUSTOTAL_MIN_DETECTIONS} engines (default 3)
 * flag it, so one noisy engine can't. A hash VirusTotal has never seen gives no verdict (not
 * "clean"): unknown to VirusTotal says nothing about the file.
 *
 * <p>The free API allows 4 lookups a minute and 500 a day, enforced here. Out of budget, a lookup
 * returns {@link ScanResult#unknown()} and {@link #ready()} turns false, so the file is left for the
 * backfill, which works through the rest as the budget allows. It runs last ({@code @Order(30)}): a
 * hit from a local scanner ends the scan first and spends no quota. Answers are cached by hash.
 */
@Slf4j
@Component
@Order(30)
public class VirusTotalScanner implements FileScanner {

  private static final String DEFAULT_BASE_URL = "https://www.virustotal.com/api/v3";
  private static final long MINUTE_MS = 60_000;
  private static final long DAY_MS = 86_400_000;
  private static final int CACHE_SIZE = 10_000;

  private final boolean enabled;
  private final String apiKey;
  private final int minDetections;
  private final int perMinute;
  private final int perDay;
  private final String baseUrl;
  private final LongSupplier clock;
  private final HttpClient http;
  private final ObjectMapper json = new ObjectMapper();

  private final Deque<Long> recent = new ArrayDeque<>();
  private long day = -1;
  private int usedToday;
  /** After a 429 from VirusTotal: no lookups before this instant. */
  private long pausedUntil;

  /** Definitive answers by SHA-256, oldest dropped first. */
  private final Map<String, ScanResult> cache =
      new LinkedHashMap<>(256, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, ScanResult> eldest) {
          return size() > CACHE_SIZE;
        }
      };

  @Autowired
  public VirusTotalScanner(
      @Value("${tracepcap.scan.virustotal.enabled:false}") boolean enabled,
      @Value("${tracepcap.scan.virustotal.api-key:}") String apiKey,
      @Value("${tracepcap.scan.virustotal.min-detections:3}") int minDetections,
      @Value("${tracepcap.scan.virustotal.requests-per-minute:4}") int perMinute,
      @Value("${tracepcap.scan.virustotal.requests-per-day:500}") int perDay) {
    this(enabled, apiKey, minDetections, perMinute, perDay, DEFAULT_BASE_URL,
        System::currentTimeMillis);
  }

  VirusTotalScanner(
      boolean enabled, String apiKey, int minDetections, int perMinute, int perDay,
      String baseUrl, LongSupplier clock) {
    this.apiKey = apiKey == null ? "" : apiKey.trim();
    this.enabled = enabled && !this.apiKey.isEmpty();
    this.minDetections = Math.max(1, minDetections);
    this.perMinute = Math.max(1, perMinute);
    this.perDay = Math.max(1, perDay);
    this.baseUrl = baseUrl;
    this.clock = clock;
    this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
    if (this.enabled) {
      log.info("VirusTotal lookup: on, hash-only, {}/min and {}/day, malicious at {}+ engines",
          this.perMinute, this.perDay, this.minDetections);
    } else if (enabled) {
      log.warn("VirusTotal lookup: FILE_SCAN_VIRUSTOTAL_ENABLED is set but VIRUSTOTAL_API_KEY is"
          + " empty; the lookup is off");
    } else {
      log.info("VirusTotal lookup: off (opt-in: FILE_SCAN_VIRUSTOTAL_ENABLED and VIRUSTOTAL_API_KEY)");
    }
  }

  @Override
  public String name() {
    return "virustotal";
  }

  @Override
  public boolean enabled() {
    return enabled;
  }

  @Override
  public String fingerprint() {
    return "min-detections=" + minDetections;
  }

  @Override
  public synchronized boolean ready() {
    return enabled && hasBudget(clock.getAsLong());
  }

  @Override
  public ScanResult scan(String sha256, byte[] data) {
    if (!enabled) return ScanResult.unknown();
    if (sha256 == null || sha256.isBlank()) return ScanResult.skipped();
    String hash = sha256.toLowerCase(Locale.ROOT);
    synchronized (this) {
      ScanResult cached = cache.get(hash);
      if (cached != null) return cached;
      long now = clock.getAsLong();
      if (!hasBudget(now)) return ScanResult.unknown(); // out of budget: the backfill retries it
      spend(now);
    }
    ScanResult result = lookup(hash);
    if (!result.failed()) {
      synchronized (this) {
        cache.put(hash, result);
      }
    }
    return result;
  }

  private ScanResult lookup(String hash) {
    HttpRequest req =
        HttpRequest.newBuilder(URI.create(baseUrl + "/files/" + hash))
            .header("x-apikey", apiKey)
            .header("accept", "application/json")
            .timeout(Duration.ofSeconds(20))
            .GET()
            .build();
    HttpResponse<String> resp;
    try {
      resp = http.send(req, HttpResponse.BodyHandlers.ofString());
    } catch (IOException e) {
      log.warn("VirusTotal lookup: unreachable ({}); leaving this file for later", e.getMessage());
      return ScanResult.unknown();
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return ScanResult.unknown();
    }
    return switch (resp.statusCode()) {
      case 200 -> interpret(resp.body());
      case 404 -> ScanResult.skipped(); // never seen by VirusTotal: no opinion, nothing to retry
      case 429 -> {
        synchronized (this) {
          pausedUntil = clock.getAsLong() + MINUTE_MS;
        }
        log.warn("VirusTotal lookup: rate limited by VirusTotal; pausing a minute");
        yield ScanResult.unknown();
      }
      case 401, 403 -> {
        log.warn("VirusTotal lookup: the API key was refused ({}); check VIRUSTOTAL_API_KEY",
            resp.statusCode());
        yield ScanResult.unknown();
      }
      default -> {
        log.warn("VirusTotal lookup: unexpected HTTP {}; leaving this file for later",
            resp.statusCode());
        yield ScanResult.unknown();
      }
    };
  }

  /** A file report: malicious at the threshold, else clean (engines looked and found nothing). */
  ScanResult interpret(String body) {
    try {
      JsonNode attrs = json.readTree(body).path("data").path("attributes");
      JsonNode stats = attrs.path("last_analysis_stats");
      if (!stats.isObject()) return ScanResult.unknown();
      int flagged = stats.path("malicious").asInt(0);
      int engines = 0;
      for (Iterator<JsonNode> it = stats.elements(); it.hasNext(); ) engines += it.next().asInt(0);
      if (flagged < minDetections) return ScanResult.clean();
      String label =
          attrs.path("popular_threat_classification").path("suggested_threat_label").asText("");
      String detail = "VirusTotal: " + flagged + "/" + engines + " engines";
      if (!label.isBlank()) detail += " (" + label + ")";
      return ScanResult.malicious(detail);
    } catch (IOException e) {
      log.warn("VirusTotal lookup: unreadable reply ({})", e.getMessage());
      return ScanResult.unknown();
    }
  }

  private boolean hasBudget(long now) {
    if (now < pausedUntil) return false;
    rollDay(now);
    if (usedToday >= perDay) return false;
    while (!recent.isEmpty() && now - recent.peekFirst() >= MINUTE_MS) recent.pollFirst();
    return recent.size() < perMinute;
  }

  private void spend(long now) {
    rollDay(now);
    recent.addLast(now);
    usedToday++;
  }

  private void rollDay(long now) {
    long d = now / DAY_MS;
    if (d != day) {
      day = d;
      usedToday = 0;
    }
  }
}
