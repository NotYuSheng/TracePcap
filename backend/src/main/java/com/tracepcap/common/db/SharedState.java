package com.tracepcap.common.db;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracepcap.common.time.ServerTime;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

/**
 * Live state every backend instance can read (#1391): what one instance holds in memory (analysis
 * progress, a chat turn, an AI job), written through so a request reaching another instance still
 * finds it. Best effort: a failure here is logged, never thrown, since the work it describes goes
 * on regardless. Values expire; a sweep, run by one instance, removes them.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class SharedState {

  private final JdbcTemplate jdbc;
  private final ObjectMapper json;
  private final ClusterLock clusterLock;

  public void put(String kind, String key, Object value, Duration ttl) {
    try {
      jdbc.update("INSERT INTO shared_state (kind, key, value, expires_at) VALUES (?, ?, CAST(? AS jsonb), ?)"
              + " ON CONFLICT (kind, key) DO UPDATE SET value = EXCLUDED.value, expires_at = EXCLUDED.expires_at",
          kind, key, json.writeValueAsString(value), Timestamp.valueOf(ServerTime.of(Instant.now().plus(ttl))));
    } catch (Exception e) {
      log.warn("Couldn't share {} {}: {}", kind, key, e.getMessage());
    }
  }

  public <T> Optional<T> get(String kind, String key, Class<T> type) {
    try {
      List<String> rows = jdbc.queryForList(
          "SELECT CAST(value AS text) FROM shared_state WHERE kind = ? AND key = ? AND expires_at > ?", String.class,
          kind, key, Timestamp.valueOf(ServerTime.of(Instant.now())));
      return rows.isEmpty() ? Optional.empty() : Optional.of(json.readValue(rows.get(0), type));
    } catch (Exception e) {
      log.warn("Couldn't read shared {} {}: {}", kind, key, e.getMessage());
      return Optional.empty();
    }
  }

  public <T> List<T> list(String kind, Class<T> type) {
    List<T> out = new ArrayList<>();
    try {
      for (String v : jdbc.queryForList("SELECT CAST(value AS text) FROM shared_state WHERE kind = ? AND expires_at > ?",
          String.class, kind, Timestamp.valueOf(ServerTime.of(Instant.now())))) {
        out.add(json.readValue(v, type));
      }
    } catch (Exception e) {
      log.warn("Couldn't list shared {}: {}", kind, e.getMessage());
    }
    return out;
  }

  public void remove(String kind, String key) {
    try {
      jdbc.update("DELETE FROM shared_state WHERE kind = ? AND key = ?", kind, key);
    } catch (Exception e) {
      log.warn("Couldn't remove shared {} {}: {}", kind, key, e.getMessage());
    }
  }

  /** Expired values go, every ten minutes, on one instance. */
  @Scheduled(fixedDelay = 600_000, initialDelay = 60_000)
  public void sweep() {
    clusterLock.runAlone("shared-state-sweep", () -> {
      int n = jdbc.update("DELETE FROM shared_state WHERE expires_at <= ?", Timestamp.valueOf(ServerTime.of(Instant.now())));
      if (n > 0) log.debug("Removed {} expired shared values", n);
    });
  }
}
