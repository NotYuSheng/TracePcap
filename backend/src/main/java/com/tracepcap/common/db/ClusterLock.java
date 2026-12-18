package com.tracepcap.common.db;

import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import javax.sql.DataSource;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

/**
 * Runs a scheduled job on one backend instance at a time (#381).
 *
 * <p>Every instance fires its {@code @Scheduled} jobs; with several behind a load balancer, an
 * hourly cleanup would run once per instance, at the same moment, racing over the same rows and
 * objects. {@link #runAlone} takes a Postgres advisory lock named after the job on a connection of
 * its own: the instance that gets it runs the job, the others skip this tick. The lock is the
 * session's, so a crashed instance's lock goes with its connection; no table, no lease to expire.
 *
 * <p>An instance that fires a moment late, after the first finished, runs it again; the jobs this
 * guards are idempotent (they delete what has expired, and find nothing the second time), so
 * retention behaves exactly as with one instance.
 *
 * <p>The lock holds one pooled connection while its job runs; the pool's request reserve (see
 * AsyncConfig) covers it, as the guarded jobs run hourly and briefly.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class ClusterLock {

  private final DataSource dataSource;

  /**
   * Runs {@code job} once no other instance is running the work named {@code name}, waiting its
   * turn (#1391): the model's one-job-at-a-time across instances. The lock is the database's, so an
   * instance that dies holding it releases it with its connection.
   */
  public <T> T runExclusively(String name, java.util.concurrent.Callable<T> job) throws Exception {
    try (Connection c = dataSource.getConnection()) {
      long key = key(name);
      try (var st = c.prepareStatement("SELECT pg_advisory_lock(?)")) {
        st.setLong(1, key);
        st.execute();
      }
      try {
        return job.call();
      } finally {
        try (var st = c.prepareStatement("SELECT pg_advisory_unlock(?)")) {
          st.setLong(1, key);
          st.execute();
        }
      }
    }
  }

  /**
   * Runs {@code job} unless another instance is running the job named {@code name}; whether it ran.
   */
  public boolean runAlone(String name, Runnable job) {
    Connection c;
    try {
      c = dataSource.getConnection();
    } catch (SQLException e) {
      log.warn("Skipping {}: no database connection to take its lock ({})", name, e.getMessage());
      return false;
    }
    long key = key(name);
    try {
      if (!call(c, "SELECT pg_try_advisory_lock(?)", key)) {
        log.debug("{} is running on another instance; skipped here", name);
        close(c);
        return false;
      }
    } catch (SQLException e) {
      log.warn("Skipping {}: couldn't take its lock ({})", name, e.getMessage());
      close(c);
      return false;
    }
    try {
      job.run();
      return true;
    } finally {
      try {
        call(c, "SELECT pg_advisory_unlock(?)", key);
        close(c);
      } catch (SQLException e) {
        // A pooled connection must not keep the lock: drop it, which releases the lock with it.
        log.warn(
            "Couldn't release the lock for {}; dropping its connection ({})", name, e.getMessage());
        try {
          c.abort(Runnable::run);
        } catch (SQLException ignored) {
          // closing below still hands it back
        }
        // Hikari frees the pool slot only on close(): an aborted connection is then evicted.
        close(c);
      }
    }
  }

  /**
   * A stable 64-bit key for a job name (FNV-1a), namespaced so other advisory locks don't collide.
   */
  static long key(String name) {
    long h = 0xCBF29CE484222325L;
    for (byte b : ("tracepcap:job:" + name).getBytes(StandardCharsets.UTF_8)) {
      h ^= b & 0xFF;
      h *= 0x100000001B3L;
    }
    return h;
  }

  private static boolean call(Connection c, String sql, long key) throws SQLException {
    try (PreparedStatement ps = c.prepareStatement(sql)) {
      ps.setLong(1, key);
      try (ResultSet rs = ps.executeQuery()) {
        return rs.next() && rs.getBoolean(1);
      }
    }
  }

  private static void close(Connection c) {
    try {
      c.close();
    } catch (SQLException ignored) {
      // returned to the pool or already gone
    }
  }
}
