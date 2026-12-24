package com.tracepcap.common.metrics;

import com.tracepcap.common.aijob.AiJobService;
import io.micrometer.core.instrument.Gauge;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.binder.MeterBinder;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executor;
import java.util.function.ToDoubleFunction;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;
import org.springframework.stereotype.Component;

/**
 * TracePcap's own numbers for Prometheus (#377, #483), beside the JVM, HTTP and pool metrics Spring
 * Boot already gives: the analysis queue, captures by status and the bytes they hold, and the AI
 * job queue. Per instance; the database-backed ones read the same rows from every instance.
 *
 * <p>The database is read at most every {@link #CACHE_MS}, however often Prometheus scrapes.
 */
@Component
public class TracePcapMetrics implements MeterBinder {

  static final long CACHE_MS = 30_000;
  static final List<String> FILE_STATUSES = List.of("UPLOADING", "PROCESSING", "COMPLETED", "FAILED");
  static final List<String> AI_JOB_STATUSES = List.of("WAITING", "RUNNING", "DONE", "FAILED", "CANCELLED");

  private final Executor analysisExecutor;
  private final JdbcTemplate jdbc;
  private final AiJobService aiJobs;

  private volatile long readAt;
  private volatile Map<String, long[]> files = Map.of();

  public TracePcapMetrics(@Qualifier("asyncAnalysisExecutor") Executor analysisExecutor, JdbcTemplate jdbc,
      AiJobService aiJobs) {
    this.analysisExecutor = analysisExecutor;
    this.jdbc = jdbc;
    this.aiJobs = aiJobs;
  }

  @Override
  public void bindTo(MeterRegistry registry) {
    pool(registry, "tracepcap.analysis.queued", "Captures waiting for an analysis thread",
        p -> p.getThreadPoolExecutor().getQueue().size());
    pool(registry, "tracepcap.analysis.running", "Captures being analysed now", ThreadPoolTaskExecutor::getActiveCount);

    for (String status : FILE_STATUSES) {
      Gauge.builder("tracepcap.files", this, m -> m.fileRow(status)[0])
          .description("Captures, by analysis status").tag("status", status.toLowerCase()).register(registry);
    }
    Gauge.builder("tracepcap.storage.bytes", this, m -> m.files().values().stream().mapToLong(r -> r[1]).sum())
        .description("Bytes of the captures held").baseUnit("bytes").register(registry);

    for (String status : AI_JOB_STATUSES) {
      Gauge.builder("tracepcap.ai.jobs", aiJobs,
              s -> s.list(null, null).stream().filter(j -> status.equalsIgnoreCase(j.getStatus())).count())
          .description("AI jobs this instance holds, by status").tag("status", status.toLowerCase())
          .register(registry);
    }
  }

  private void pool(MeterRegistry registry, String name, String description,
      ToDoubleFunction<ThreadPoolTaskExecutor> value) {
    if (!(analysisExecutor instanceof ThreadPoolTaskExecutor pool)) return;
    Gauge.builder(name, pool, value).description(description).register(registry);
  }

  private long[] fileRow(String status) {
    return files().getOrDefault(status, new long[] {0, 0});
  }

  /** status → {count, bytes}, from the database at most every {@link #CACHE_MS}. */
  private Map<String, long[]> files() {
    long now = System.currentTimeMillis();
    if (now - readAt < CACHE_MS) return files;
    synchronized (this) {
      if (now - readAt < CACHE_MS) return files;
      Map<String, long[]> next = new ConcurrentHashMap<>();
      try {
        jdbc.query("SELECT status, count(*), COALESCE(sum(file_size), 0) FROM files GROUP BY status",
            rs -> {
              next.put(rs.getString(1).toUpperCase(), new long[] {rs.getLong(2), rs.getLong(3)});
            });
        files = next;
      } catch (RuntimeException e) {
        // A scrape while the database is away shows the last numbers, not an error.
      }
      readAt = now;
      return files;
    }
  }
}
