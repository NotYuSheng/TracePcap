package com.tracepcap.integration;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.common.time.ServerTime;
import db.migration.V93__store_times_in_utc;
import java.sql.Connection;
import javax.sql.DataSource;
import org.flywaydb.core.api.migration.Context;
import org.mockito.Mockito;
import java.util.List;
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

/** V93 (#1403) moves every time stored in the server's old zone to UTC, and nothing twice. */
@SpringBootTest
@Testcontainers
class UtcMigrationIntegrationTest {

  @Container
  static final PostgreSQLContainer<?> POSTGRES =
      new PostgreSQLContainer<>(DockerImageName.parse("postgres:15-alpine"));

  // Image source: Chainguard, NOT Docker Hub or quay.io. MinIO removed its community images from
  // every public registry in 2026 (Docker Hub deleted minio/minio; the quay.io/minio repos were made
  // private and now return "unauthorized"), so the old tags no longer pull on a clean CI runner.
  // cgr.dev/chainguard/minio is a drop-in server that pulls anonymously. The distroless `:latest` is
  // enough here — Testcontainers polls /minio/health/ready over HTTP from the host, so no in-container
  // curl/shell is needed (the compose stack uses the `-dev` variant for its own healthcheck). Floating
  // tag, not a digest: Chainguard's free tier serves only `:latest` and garbage-collects old digests.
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
  @Autowired private DataSource dataSource;

  private void migrateFrom(String zone) throws Exception {
    String saved = System.getProperty(ServerTime.STARTED_IN_PROPERTY);
    System.setProperty(ServerTime.STARTED_IN_PROPERTY, zone);
    try (Connection c = dataSource.getConnection()) {
      Context ctx = Mockito.mock(Context.class);
      Mockito.when(ctx.getConnection()).thenReturn(c);
      new V93__store_times_in_utc().migrate(ctx);
    } finally {
      if (saved == null) System.clearProperty(ServerTime.STARTED_IN_PROPERTY);
      else System.setProperty(ServerTime.STARTED_IN_PROPERTY, saved);
    }
  }

  /** Singapore is UTC+8 all year. The row's updated_at trigger must not restamp it. */
  @Test
  void aTimeWrittenInSingaporeMovesToUtcAndItsTriggerStaysQuiet() throws Exception {
    jdbc.update("DELETE FROM entity_notes");
    jdbc.update(
        "INSERT INTO entity_notes (entity_type, entity_key, note, created_at, updated_at)"
            + " VALUES ('ip', '10.0.0.1', 'v93', TIMESTAMP '2020-07-07 17:46:33', TIMESTAMP '2020-07-07 18:00:00')");

    migrateFrom("Asia/Singapore");

    var row = jdbc.queryForMap("SELECT created_at::text AS c, updated_at::text AS u FROM entity_notes WHERE note = 'v93'");
    assertThat(row.get("c")).isEqualTo("2020-07-07 09:46:33");
    assertThat(row.get("u")).isEqualTo("2020-07-07 10:00:00");
  }

  @Test
  void aServerAlreadyOnUtcMovesNothing() throws Exception {
    jdbc.update("DELETE FROM entity_notes");
    jdbc.update(
        "INSERT INTO entity_notes (entity_type, entity_key, note, created_at, updated_at)"
            + " VALUES ('ip', '10.0.0.2', 'utc', TIMESTAMP '2020-07-07 09:46:33', TIMESTAMP '2020-07-07 09:46:33')");

    migrateFrom("UTC");

    assertThat(jdbc.queryForObject("SELECT created_at::text FROM entity_notes WHERE note = 'utc'", String.class))
        .isEqualTo("2020-07-07 09:46:33");
  }

  /** Packets move through their partitioned parent; certificate dates were UTC already. */
  @Test
  void everyTimeColumnMovesOnceAndCertificateDatesStay() throws Exception {
    try (Connection c = dataSource.getConnection()) {
      var columns = V93__store_times_in_utc.timestampColumns(c);
      assertThat(columns).containsKey("packets").containsKey("files").doesNotContainKey("flyway_schema_history");
      assertThat(columns.keySet()).noneMatch(t -> t.startsWith("packets_"));
      assertThat(columns.get("conversations")).contains("start_time", "end_time")
          .doesNotContain("tls_not_before", "tls_not_after");
    }
  }
}
