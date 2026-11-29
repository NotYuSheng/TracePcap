package com.tracepcap.integration;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.common.time.ServerTime;
import db.migration.V93__store_times_in_utc;
import db.migration.V94__store_times_in_utc_json_and_identities;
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

  /** A fixed-offset TZ ("GMT+08:00", which Postgres would read with the sign flipped) moves too. */
  @Test
  void aFixedOffsetZoneMovesByItsOffset() throws Exception {
    jdbc.update("DELETE FROM entity_notes");
    jdbc.update(
        "INSERT INTO entity_notes (entity_type, entity_key, note, created_at, updated_at)"
            + " VALUES ('ip', '10.0.0.3', 'gmt', TIMESTAMP '2020-07-07 17:46:33', TIMESTAMP '2020-07-07 17:46:33')");

    migrateFrom("GMT+08:00");

    assertThat(jdbc.queryForObject("SELECT created_at::text FROM entity_notes WHERE note = 'gmt'", String.class))
        .isEqualTo("2020-07-07 09:46:33");
  }

  /** A later device's key carries its start: it moves with the occupancy, so labels still match. */
  @Test
  void aDeviceKeysStartMovesWithIt() throws Exception {
    jdbc.update("DELETE FROM entity_notes");
    jdbc.update(
        "INSERT INTO entity_notes (entity_type, entity_key, note, created_at, updated_at) VALUES"
            + " ('ip', '10.0.0.5@2020-07-07T17:46:33.400', 'later', now(), now()),"
            + " ('ip', '10.0.0.5~vlan:20@2020-07-07T17:46', 'other-net', now(), now()),"
            + " ('ip', '10.0.0.5', 'first', now(), now())");

    migrateFrom("Asia/Singapore");

    assertThat(jdbc.queryForList("SELECT entity_key FROM entity_notes ORDER BY note", String.class))
        .containsExactly("10.0.0.5", "10.0.0.5@2020-07-07T09:46:33.400", "10.0.0.5~vlan:20@2020-07-07T09:46");
  }

  /** A restart after some tables moved carries on from there and moves nothing twice. */
  @Test
  void aRestartResumesWithoutMovingATableTwice() throws Exception {
    jdbc.update("DELETE FROM entity_notes");
    jdbc.update(
        "INSERT INTO entity_notes (entity_type, entity_key, note, created_at, updated_at)"
            + " VALUES ('ip', '10.0.0.6', 'resumed', TIMESTAMP '2020-07-07 09:46:33', TIMESTAMP '2020-07-07 09:46:33')");
    jdbc.execute("CREATE TABLE IF NOT EXISTS v93_moved (what text PRIMARY KEY, rows bigint, moved_at timestamp)");
    jdbc.update("INSERT INTO v93_moved (what, rows, moved_at) VALUES ('entity_notes', 1, now())");

    migrateFrom("Asia/Singapore");

    assertThat(jdbc.queryForObject("SELECT created_at::text FROM entity_notes WHERE note = 'resumed'", String.class))
        .isEqualTo("2020-07-07 09:46:33");
    assertThat(jdbc.queryForObject("SELECT to_regclass('v93_moved') IS NULL", Boolean.class)).isTrue();
  }

  @Test
  void movedKeyLeavesAnythingElseAlone() {
    java.util.function.UnaryOperator<java.time.LocalDateTime> minus8 = t -> t.minusHours(8);
    assertThat(V93__store_times_in_utc.movedKey("10.0.0.5", minus8)).isNull();
    assertThat(V93__store_times_in_utc.movedKey("user@example", minus8)).isNull();
    assertThat(V93__store_times_in_utc.movedKey("fd00::1@2020-07-07T00:10", minus8)).isEqualTo("fd00::1@2020-07-06T16:10");
  }

  /** Two keys exactly the offset apart: renaming one onto the other's old value must not collide. */
  @Test
  void keysTheOffsetApartMoveWithoutColliding() throws Exception {
    jdbc.update("DELETE FROM entity_notes");
    jdbc.update(
        "INSERT INTO entity_notes (entity_type, entity_key, note, created_at, updated_at) VALUES"
            + " ('ip', '10.0.0.5@2024-01-01T10:00', 'late', now(), now()),"
            + " ('ip', '10.0.0.5@2024-01-01T02:00', 'early', now(), now())");

    migrateFrom("Asia/Singapore");

    assertThat(jdbc.queryForList("SELECT entity_key FROM entity_notes ORDER BY note", String.class))
        .containsExactly("10.0.0.5@2023-12-31T18:00", "10.0.0.5@2024-01-01T02:00");
  }

  /**
   * In an hour a daylight-saving change repeats, a key moves exactly as the column it names: by
   * Postgres's rule, not Java's (#1413 review).
   */
  @Test
  void aRepeatedHourMovesTheKeyAsTheColumn() throws Exception {
    jdbc.update("DELETE FROM entity_notes");
    jdbc.update(
        "INSERT INTO entity_notes (entity_type, entity_key, note, created_at, updated_at) VALUES"
            + " ('ip', '10.0.0.7@2024-10-27T01:30', 'dst', TIMESTAMP '2024-10-27 01:30:00', now())");

    migrateFrom("Europe/London");

    var row = jdbc.queryForMap("SELECT entity_key AS k, to_char(created_at, 'YYYY-MM-DD\"T\"HH24:MI') AS c FROM entity_notes WHERE note = 'dst'");
    assertThat((String) row.get("k")).isEqualTo("10.0.0.7@" + row.get("c"));
  }

  /** Partitions move one by one (never their parent too); certificate dates were UTC already. */
  @Test
  void everyTimeColumnMovesOnceAndCertificateDatesStay() throws Exception {
    try (Connection c = dataSource.getConnection()) {
      var columns = V93__store_times_in_utc.timestampColumns(c);
      assertThat(columns).containsKey("files").doesNotContainKey("packets").doesNotContainKey("flyway_schema_history");
      assertThat(columns.get("conversations")).contains("start_time", "end_time")
          .doesNotContain("tls_not_before", "tls_not_after");
    }
  }

  private void migrateV94From(String zone) throws Exception {
    String saved = System.getProperty(ServerTime.STARTED_IN_PROPERTY);
    System.setProperty(ServerTime.STARTED_IN_PROPERTY, zone);
    try (Connection c = dataSource.getConnection()) {
      Context ctx = Mockito.mock(Context.class);
      Mockito.when(ctx.getConnection()).thenReturn(c);
      new V94__store_times_in_utc_json_and_identities().migrate(ctx);
    } finally {
      if (saved == null) System.clearProperty(ServerTime.STARTED_IN_PROPERTY);
      else System.setProperty(ServerTime.STARTED_IN_PROPERTY, saved);
    }
  }

  /** V94: times inside the audit log's JSON, once, and a saved identity's device key (#1413 review). */
  @Test
  void v94MovesJsonTimesOnceAndIdentityKeys() throws Exception {
    jdbc.update("DELETE FROM audit_log WHERE actor = 'v94'");
    jdbc.update(
        "INSERT INTO audit_log (actor, action, target_type, after_value) VALUES ('v94', 'UPDATE', 'SUBNET',"
            + " CAST(? AS jsonb))",
        "{\"updatedAt\":\"2026-11-01T17:00:00.5\",\"nested\":[{\"at\":\"2026-11-01T17:00\"}],"
            + "\"already\":\"2026-11-01T09:00:00Z\",\"label\":\"zz\"}");
    identityWithoutAFile("v94", "INSERT INTO host_identities (file_id, ip, primary_label, basis, confidence)"
              + " VALUES (gen_random_uuid(), '10.0.0.8@2020-07-07T17:46:33.400', 'v94', 'INFERRED', 80)");

    migrateV94From("Asia/Singapore");

    String after = jdbc.queryForObject("SELECT after_value::text FROM audit_log WHERE actor = 'v94'", String.class);
    assertThat(after)
        .contains("\"updatedAt\": \"2026-11-01T09:00:00.500Z\"", "\"at\": \"2026-11-01T09:00Z\"",
            "\"already\": \"2026-11-01T09:00:00Z\"", "\"label\": \"zz\"");
    assertThat(jdbc.queryForObject("SELECT ip FROM host_identities WHERE primary_label = 'v94'", String.class))
        .isEqualTo("10.0.0.8@2020-07-07T09:46:33.400");
    // A JSON time already moved has a Z: moving again leaves it, so a restart part-way is safe
    var sgt = java.time.ZoneId.of("Asia/Singapore");
    String once = V94__store_times_in_utc_json_and_identities.moved("{\"t\":\"2026-11-01T17:00\"}", sgt);
    assertThat(V94__store_times_in_utc_json_and_identities.moved(once, sgt)).isEqualTo(once);
  }

  /** A restart after the identity keys moved doesn't move them again. */
  @Test
  void v94DoesntMoveIdentityKeysTwice() throws Exception {
    identityWithoutAFile("v94b", "INSERT INTO host_identities (file_id, ip, primary_label, basis, confidence)"
              + " VALUES (gen_random_uuid(), '10.0.0.9@2020-07-07T09:46', 'v94b', 'INFERRED', 80)");
    jdbc.execute("CREATE TABLE IF NOT EXISTS v94_moved (what text PRIMARY KEY)");
    jdbc.update("INSERT INTO v94_moved (what) VALUES ('identity keys') ON CONFLICT DO NOTHING");

    migrateV94From("Asia/Singapore");

    assertThat(jdbc.queryForObject("SELECT ip FROM host_identities WHERE primary_label = 'v94b'", String.class))
        .isEqualTo("10.0.0.9@2020-07-07T09:46");
  }

  /** A saved identity on a stand-in file of its own (the identity's file must exist). */
  private void identityWithoutAFile(String label, String insert) {
    java.util.UUID file = java.util.UUID.randomUUID();
    jdbc.update(
        "INSERT INTO files (id, file_name, file_size, minio_path, uploaded_at, status)"
            + " VALUES (?, ?, 0, 'none', now(), 'COMPLETED')", file, "v94-" + label + ".pcap");
    jdbc.update("DELETE FROM host_identities WHERE primary_label = ?", label);
    jdbc.update(insert.replace("gen_random_uuid()", "'" + file + "'"));
  }
}
