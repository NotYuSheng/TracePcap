package com.tracepcap.common.db;

import com.tracepcap.common.time.ServerTime;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import java.sql.Timestamp;
import java.time.Duration;
import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * This backend instance, and which others are alive (#1391). Each instance has an id for its run
 * and heartbeats it; running work records its instance, and recovery touches only work whose
 * instance stopped heartbeating, never a live peer's.
 *
 * <p>The heartbeat is every instance's own, so it runs on a timer of its own rather than a
 * {@code @Scheduled} job (those run on one instance, under {@link ClusterLock}).
 */
@Slf4j
@Component
public class InstanceRegistry {

  static final Duration BEAT = Duration.ofSeconds(20);
  /** Silent this long, an instance counts as gone: several missed beats, not one slow one. */
  static final Duration GONE_AFTER = Duration.ofSeconds(90);

  private final JdbcTemplate jdbc;
  private final UUID id = UUID.randomUUID();
  private final ScheduledExecutorService timer = Executors.newSingleThreadScheduledExecutor(r -> {
    Thread t = new Thread(r, "instance-heartbeat");
    t.setDaemon(true);
    return t;
  });

  public InstanceRegistry(JdbcTemplate jdbc) {
    this.jdbc = jdbc;
  }

  @PostConstruct
  void start() {
    Timestamp now = now();
    jdbc.update("INSERT INTO backend_instances (id, started_at, heartbeat_at) VALUES (?, ?, ?)", id, now, now);
    timer.scheduleAtFixedRate(this::beat, BEAT.toSeconds(), BEAT.toSeconds(), TimeUnit.SECONDS);
    log.info("Backend instance {} started", id);
  }

  @PreDestroy
  void stop() {
    timer.shutdownNow();
    try {
      jdbc.update("DELETE FROM backend_instances WHERE id = ?", id);
    } catch (RuntimeException e) {
      // Shutting down; its silence says the same.
    }
  }

  private void beat() {
    try {
      jdbc.update("UPDATE backend_instances SET heartbeat_at = ? WHERE id = ?", now(), id);
      // Rows of instances long gone, so the table doesn't grow.
      jdbc.update("DELETE FROM backend_instances WHERE heartbeat_at < ?",
          Timestamp.valueOf(ServerTime.of(Instant.now().minus(Duration.ofDays(1)))));
    } catch (RuntimeException e) {
      log.warn("Instance heartbeat failed: {}", e.getMessage());
    }
  }

  /** This instance, for the work it starts. */
  public UUID id() {
    return id;
  }

  /** The instances heard from lately, this one included. */
  public Set<UUID> alive() {
    Set<UUID> out = new HashSet<>(jdbc.queryForList(
        "SELECT id FROM backend_instances WHERE heartbeat_at > ?", UUID.class,
        Timestamp.valueOf(ServerTime.of(Instant.now().minus(GONE_AFTER)))));
    out.add(id);
    return out;
  }

  private static Timestamp now() {
    return Timestamp.valueOf(ServerTime.of(Instant.now()));
  }
}
