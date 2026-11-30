package com.tracepcap.integration;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.common.db.ClusterLock;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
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
    AtomicBoolean firstRan = new AtomicBoolean();
    Thread first =
        new Thread(
            () ->
                firstRan.set(
                    lock.runAlone(
                        "demo-job",
                        () -> {
                          started.countDown();
                          try {
                            release.await(10, TimeUnit.SECONDS);
                          } catch (InterruptedException e) {
                            Thread.currentThread().interrupt();
                          }
                        })));
    first.start();
    AtomicBoolean ranSecond = new AtomicBoolean();
    try {
      assertThat(started.await(10, TimeUnit.SECONDS)).isTrue();
      // Another connection, as another instance would have: the lock is held, so it skips.
      assertThat(lock.runAlone("demo-job", () -> ranSecond.set(true))).isFalse();
      assertThat(ranSecond).isFalse();
      // A different job isn't blocked by it.
      assertThat(lock.runAlone("other-job", () -> {})).isTrue();
    } finally {
      release.countDown();
      first.join(10_000);
    }
    assertThat(firstRan).isTrue();
    // Released when the first finished.
    assertThat(lock.runAlone("demo-job", () -> ranSecond.set(true))).isTrue();
    assertThat(ranSecond).isTrue();
  }

  @Test
  void aJobThatThrowsStillReleasesTheLock() {
    try {
      lock.runAlone(
          "failing-job",
          () -> {
            throw new IllegalStateException("boom");
          });
    } catch (IllegalStateException expected) {
      // the job's own failure reaches the caller
    }
    assertThat(lock.runAlone("failing-job", () -> {})).isTrue();
  }

  @Test
  void keysAreStablePerName() {
    assertThat(com.tracepcap.common.db.ClusterLockTestAccess.key("file-cleanup"))
        .isEqualTo(com.tracepcap.common.db.ClusterLockTestAccess.key("file-cleanup"));
    assertThat(com.tracepcap.common.db.ClusterLockTestAccess.key("file-cleanup"))
        .isNotEqualTo(com.tracepcap.common.db.ClusterLockTestAccess.key("packet-prune"));
  }
}
