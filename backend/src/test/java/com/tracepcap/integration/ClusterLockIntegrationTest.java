package com.tracepcap.integration;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.common.db.ClusterLock;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.containers.GenericContainer;
import org.testcontainers.containers.PostgreSQLContainer;
import org.testcontainers.containers.wait.strategy.Wait;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.utility.DockerImageName;

/** Scheduled jobs run on one backend instance at a time (#381). */
@SpringBootTest
@Testcontainers
class ClusterLockIntegrationTest {

  @Container
  static final PostgreSQLContainer<?> POSTGRES =
      new PostgreSQLContainer<>(DockerImageName.parse("postgres:15-alpine"));

  // Chainguard MinIO: see HoneypotLookupIntegrationTest for why not Docker Hub or quay.io.
  @Container
  static final GenericContainer<?> MINIO =
      new GenericContainer<>(DockerImageName.parse("cgr.dev/chainguard/minio:latest"))
          .withEnv("MINIO_ROOT_USER", "minioadmin")
          .withEnv("MINIO_ROOT_PASSWORD", "minioadmin")
          .withCommand("server", "/data")
          .withExposedPorts(9000)
          .waitingFor(Wait.forHttp("/minio/health/ready").forPort(9000));

  @DynamicPropertySource
  static void properties(DynamicPropertyRegistry registry) {
    registry.add("spring.datasource.url", POSTGRES::getJdbcUrl);
    registry.add("spring.datasource.username", POSTGRES::getUsername);
    registry.add("spring.datasource.password", POSTGRES::getPassword);
    registry.add(
        "minio.endpoint", () -> "http://" + MINIO.getHost() + ":" + MINIO.getMappedPort(9000));
    registry.add("minio.access-key", () -> "minioadmin");
    registry.add("minio.secret-key", () -> "minioadmin");
  }

  @Autowired private ClusterLock lock;


  @Test
  void whileOneInstanceRunsAJobAnotherSkipsIt() throws Exception {
    CountDownLatch started = new CountDownLatch(1), release = new CountDownLatch(1);
    Thread first = new Thread(() -> lock.runAlone("demo-job", () -> {
      started.countDown();
      try {
        release.await(10, TimeUnit.SECONDS);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
      }
    }));
    first.start();
    assertThat(started.await(10, TimeUnit.SECONDS)).isTrue();
    AtomicBoolean ranSecond = new AtomicBoolean();
    // Another connection, as another instance would have: the lock is held, so it skips.
    assertThat(lock.runAlone("demo-job", () -> ranSecond.set(true))).isFalse();
    assertThat(ranSecond).isFalse();
    // A different job isn't blocked by it.
    assertThat(lock.runAlone("other-job", () -> {})).isTrue();
    release.countDown();
    first.join(10_000);
    // Released when the first finished.
    assertThat(lock.runAlone("demo-job", () -> ranSecond.set(true))).isTrue();
    assertThat(ranSecond).isTrue();
  }

  @Test
  void aJobThatThrowsStillReleasesTheLock() {
    try {
      lock.runAlone("failing-job", () -> {
        throw new IllegalStateException("boom");
      });
    } catch (IllegalStateException expected) {
      // the job's own failure reaches the caller
    }
    assertThat(lock.runAlone("failing-job", () -> {})).isTrue();
  }

  @Test
  void keysAreStablePerName() {
    assertThat(com.tracepcap.common.db.ClusterLockTestAccess.key("file-cleanup")).isEqualTo(com.tracepcap.common.db.ClusterLockTestAccess.key("file-cleanup"));
    assertThat(com.tracepcap.common.db.ClusterLockTestAccess.key("file-cleanup")).isNotEqualTo(com.tracepcap.common.db.ClusterLockTestAccess.key("packet-prune"));
  }
}
