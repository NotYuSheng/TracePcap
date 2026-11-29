package com.tracepcap.integration;

import static org.assertj.core.api.Assertions.assertThat;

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

/** V95 moves the old evidence-axis overrides into host-identity evidence (#536). */
@SpringBootTest
@Testcontainers
class AxisOverrideMigrationIntegrationTest {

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
  @Autowired private javax.sql.DataSource dataSource;

  @Test
  void axisOverridesBecomeIdentityEvidenceAndAxisRowsGo() throws Exception {
    UUID file = UUID.randomUUID();
    jdbc.update(
        "INSERT INTO files (id, file_name, file_size, minio_path, uploaded_at, status) VALUES (?, ?, 1, ?, ?, 'COMPLETED')",
        file, "f.pcap", "f.pcap", LocalDateTime.now());
    String override = "INSERT INTO human_overrides (question, file_id, entity_key, label, rationale, actor)"
        + " VALUES (?, ?, ?, ?, ?, ?)";
    jdbc.update(override, "host-hardware", file, "10.0.0.1", "Router", "MAC is a Cisco", "alice");
    jdbc.update(override, "host-behaviour", file, "10.0.0.2", "Server", null, "bob");
    jdbc.update(override, "host-identity", file, "10.0.0.3", "Laptop", null, "carol");
    // Carried forward to this snapshot: derived, so it goes rather than becoming evidence.
    jdbc.update("INSERT INTO human_overrides (question, file_id, entity_key, label, actor, origin)"
        + " VALUES ('host-service', ?, '10.0.0.6', 'Web Server', 'frank', 'CARRIED_FORWARD')", file);
    // Stale: its warning moves into the reason.
    jdbc.update("INSERT INTO human_overrides (question, file_id, entity_key, label, actor, stale_since,"
        + " stale_fields) VALUES ('host-hardware', ?, '10.0.0.7', 'Printer', 'gina', now(),"
        + " '[\"MAC changed\"]'::jsonb)", file);
    String evidence = "INSERT INTO manual_evidence (question, file_id, entity_key, label, weight, reason, actor)"
        + " VALUES (?, ?, ?, ?, ?, ?, ?)";
    jdbc.update(evidence, "host-service", file, "10.0.0.4", "Web Server", 30, "never read", "dave");
    jdbc.update(evidence, "host-identity", file, "10.0.0.5", "IoT Device", 20, "kept", "erin");

    // Flyway already ran V95 on an empty table; run it again over these rows.
    try (var conn = dataSource.getConnection()) {
      org.springframework.jdbc.datasource.init.ScriptUtils.executeSqlScript(conn,
          new org.springframework.core.io.ClassPathResource("db/migration/V95__axis_overrides_to_identity_evidence.sql"));
    }

    assertThat(jdbc.queryForList(
            "SELECT question || ':' || entity_key FROM human_overrides WHERE file_id = ?", String.class, file))
        .containsExactly("host-identity:10.0.0.3");
    List<String> ev = jdbc.queryForList(
        "SELECT question || '|' || entity_key || '|' || label || '|' || weight || '|' || reason || '|' || actor"
            + " FROM manual_evidence WHERE file_id = ? ORDER BY entity_key", String.class, file);
    assertThat(ev).containsExactly(
        "host-identity|10.0.0.1|Router|80|Moved from the Hardware correction: MAC is a Cisco|alice",
        "host-identity|10.0.0.2|Server|80|Moved from the Behaviour correction|bob",
        "host-identity|10.0.0.5|IoT Device|20|kept|erin",
        "host-identity|10.0.0.7|Printer|80|Moved from the Hardware correction (it was flagged stale: MAC changed)|gina");
  }
}
