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

  /** A stand-in file for V94's rows (an identity's file must exist); its rows go with it. */
  private java.util.UUID standInFile(String name) {
    java.util.UUID file = java.util.UUID.randomUUID();
    jdbc.update(
        "INSERT INTO files (id, file_name, file_size, minio_path, uploaded_at, status)"
            + " VALUES (?, ?, 0, 'none', now(), 'COMPLETED')", file, name);
    return file;
  }

  private void occupancy(java.util.UUID file, String ip, int idx, String deviceKey, String startsAt) {
    jdbc.update(
        "INSERT INTO ip_occupancies (file_id, ip, idx, device_key, starts_at) VALUES (?, ?, ?, ?, CAST(? AS timestamp))",
        file, ip, idx, deviceKey, startsAt);
  }

  private void identity(java.util.UUID file, String key, String label) {
    jdbc.update(
        "INSERT INTO host_identities (file_id, ip, primary_label, basis, confidence) VALUES (?, ?, ?, 'INFERRED', 80)",
        file, key, label);
  }

  private String identityKey(String label) {
    return jdbc.queryForObject("SELECT ip FROM host_identities WHERE primary_label = ?", String.class, label);
  }

  private void dropStandIn(java.util.UUID file) {
    jdbc.update("DELETE FROM host_identities WHERE file_id = ?", file);
    jdbc.update("DELETE FROM ip_occupancies WHERE file_id = ?", file);
    jdbc.update("DELETE FROM files WHERE id = ?", file);
  }

  /**
   * V94 moves an identity key still on the old clock (no occupancy has it; its moved form one
   * has), and leaves one written after V93, already UTC (an occupancy has it) (#1416 review).
   */
  @Test
  void v94MovesOnlyIdentityKeysStillOnTheOldClock() throws Exception {
    var file = standInFile("v94-keys.pcap");
    try {
      // Occupancies, moved by V93: one with its key stored, one worked out from its start
      occupancy(file, "10.0.0.8", 1, "10.0.0.8@2020-07-07T09:46:33.400", "2020-07-07 09:46:33.4");
      occupancy(file, "10.0.0.9", 1, null, "2020-07-07 10:00:00");
      identity(file, "10.0.0.8@2020-07-07T17:46:33.400", "v94-old");      // before V93
      identity(file, "10.0.0.9@2020-07-07T18:00", "v94-old-derived");     // before V93, key worked out
      identity(file, "10.0.0.9@2020-07-07T10:00", "v94-new");             // after V93: already UTC
      identity(file, "10.0.0.7@2020-07-07T17:00", "v94-orphan");          // names no device either way

      migrateV94From("Asia/Singapore");

      assertThat(identityKey("v94-old")).isEqualTo("10.0.0.8@2020-07-07T09:46:33.400");
      assertThat(identityKey("v94-new")).isEqualTo("10.0.0.9@2020-07-07T10:00");
      // Its device has the newer identity: the older one is left, not moved onto it
      assertThat(identityKey("v94-old-derived")).isEqualTo("10.0.0.9@2020-07-07T18:00");
      assertThat(identityKey("v94-orphan")).isEqualTo("10.0.0.7@2020-07-07T17:00");
    } finally {
      dropStandIn(file);
    }
  }

  /** V94: zone-less times inside the audit log's JSON move once, and nothing else in it changes. */
  @Test
  void v94MovesJsonTimesOnce() throws Exception {
    jdbc.update("DELETE FROM audit_log WHERE actor = 'v94'");
    try {
      jdbc.update(
          "INSERT INTO audit_log (actor, action, target_type, after_value) VALUES ('v94', 'UPDATE', 'SUBNET',"
              + " CAST(? AS jsonb))",
          "{\"updatedAt\":\"2026-11-01T17:00:00.5\",\"nested\":[{\"at\":\"2026-11-01T17:00\"}],"
              + "\"already\":\"2026-11-01T09:00:00Z\",\"label\":\"zz\",\"score\":0.12345678901234567890}");

      migrateV94From("Asia/Singapore");

      String after = jdbc.queryForObject("SELECT after_value::text FROM audit_log WHERE actor = 'v94'", String.class);
      assertThat(after)
          .contains("\"updatedAt\": \"2026-11-01T09:00:00.500Z\"", "\"at\": \"2026-11-01T09:00Z\"",
              "\"already\": \"2026-11-01T09:00:00Z\"", "\"label\": \"zz\"", "0.1234567890123456789");
      // A JSON time already moved has a Z: moving again leaves it, so a restart part-way is safe
      java.util.function.UnaryOperator<java.time.LocalDateTime> minus8 = t -> t.minusHours(8);
      String once = V94__store_times_in_utc_json_and_identities.moved("{\"t\":\"2026-11-01T17:00\"}", minus8);
      assertThat(V94__store_times_in_utc_json_and_identities.moved(once, minus8)).isEqualTo(once);
    } finally {
      jdbc.update("DELETE FROM audit_log WHERE actor = 'v94'");
    }
  }

  /** A restart after the identity keys moved doesn't move them again. */
  @Test
  void v94DoesntMoveIdentityKeysTwice() throws Exception {
    var file = standInFile("v94-twice.pcap");
    try {
      occupancy(file, "10.0.0.8", 1, "10.0.0.8@2020-07-07T09:46", "2020-07-07 09:46:00");
      identity(file, "10.0.0.8@2020-07-07T17:46", "v94b");
      jdbc.execute("CREATE TABLE IF NOT EXISTS v94_moved (what text PRIMARY KEY)");
      jdbc.update("INSERT INTO v94_moved (what) VALUES ('identity keys') ON CONFLICT DO NOTHING");

      migrateV94From("Asia/Singapore");

      assertThat(identityKey("v94b")).isEqualTo("10.0.0.8@2020-07-07T17:46");
    } finally {
      dropStandIn(file);
      jdbc.execute("DROP TABLE IF EXISTS v94_moved");
    }
  }

  /** An id TimeZone doesn't know reads as GMT there: it must stop the upgrade, not skip it. */
  @Test
  void anUnknownStartedInZoneStopsTheUpgrade() {
    String saved = System.getProperty(ServerTime.STARTED_IN_PROPERTY);
    System.setProperty(ServerTime.STARTED_IN_PROPERTY, "Asia/Singapur");
    try {
      org.assertj.core.api.Assertions.assertThatThrownBy(ServerTime::startedIn)
          .isInstanceOf(IllegalStateException.class).hasMessageContaining("Asia/Singapur");
      System.setProperty(ServerTime.STARTED_IN_PROPERTY, "PST");
      assertThat(ServerTime.startedIn().getId()).isEqualTo("America/Los_Angeles");
    } finally {
      if (saved == null) System.clearProperty(ServerTime.STARTED_IN_PROPERTY);
      else System.setProperty(ServerTime.STARTED_IN_PROPERTY, saved);
    }
  }
}
