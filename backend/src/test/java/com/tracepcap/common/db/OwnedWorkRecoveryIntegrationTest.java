package com.tracepcap.common.db;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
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

/** Several instances (#1391): restart recovery touches only work whose instance is gone, never a live peer's. */
@SpringBootTest
@Testcontainers
class OwnedWorkRecoveryIntegrationTest {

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

  @Autowired private JdbcTemplate jdbc;
  @Autowired private InstanceRegistry instances;
  @Autowired private com.tracepcap.signatures.service.RuleReapplyJobService ruleJobs;

  private UUID job(UUID owner) {
    UUID id = UUID.randomUUID();
    jdbc.update("INSERT INTO rule_reapply_jobs (id, status, total, requested_by, created_at, kind, owner_instance)"
        + " VALUES (?, 'RUNNING', 0, 'ana', now(), 'REAPPLY', ?)", id, owner);
    return id;
  }

  private String status(UUID id) {
    return jdbc.queryForObject("SELECT status FROM rule_reapply_jobs WHERE id = ?", String.class, id);
  }

  @Test
  void aGonePeersJobIsInterrupted_aLivePeersIsLeftRunning() {
    UUID livePeer = UUID.randomUUID(), gonePeer = UUID.randomUUID();
    jdbc.update("INSERT INTO backend_instances (id, started_at, heartbeat_at) VALUES (?, now(), now())", livePeer);
    jdbc.update("INSERT INTO backend_instances (id, started_at, heartbeat_at)"
        + " VALUES (?, now() - interval '1 hour', now() - interval '10 minutes')", gonePeer);
    UUID mine = job(instances.id()), peers = job(livePeer), orphan = job(gonePeer), legacy = job(null);

    assertThat(instances.alive()).contains(instances.id(), livePeer).doesNotContain(gonePeer);
    ruleJobs.markInterrupted();

    assertThat(status(mine)).isEqualTo("RUNNING");
    assertThat(status(peers)).as("a live peer's job").isEqualTo("RUNNING");
    assertThat(status(orphan)).isEqualTo("INTERRUPTED");
    assertThat(status(legacy)).as("from before owners were recorded").isEqualTo("INTERRUPTED");
    jdbc.update("DELETE FROM rule_reapply_jobs WHERE id IN (?, ?, ?, ?)", mine, peers, orphan, legacy);
    jdbc.update("DELETE FROM backend_instances WHERE id IN (?, ?)", livePeer, gonePeer);
  }
}
