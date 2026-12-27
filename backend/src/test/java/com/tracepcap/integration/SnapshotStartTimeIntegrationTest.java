package com.tracepcap.integration;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.monitor.dto.NetworkSnapshotDto;
import com.tracepcap.monitor.service.SnapshotService;
import java.time.Instant;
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

/** A capture's start time set by hand (#359): the network's order follows it, and clearing it goes back. */
@SpringBootTest
@Testcontainers
class SnapshotStartTimeIntegrationTest {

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
  @Autowired private SnapshotService snapshots;

  private UUID file(int day) {
    UUID file = UUID.randomUUID();
    jdbc.update(
        "INSERT INTO files (id, file_name, file_size, minio_path, uploaded_at, status, start_time, end_time)"
            + " VALUES (?, ?, 1, ?, ?, 'COMPLETED', ?, ?)",
        file, "week" + day + ".pcap", "f.pcap", LocalDateTime.now(),
        LocalDateTime.of(2026, 1, day, 9, 0), LocalDateTime.of(2026, 1, day, 10, 0));
    return file;
  }

  private UUID snapshot(UUID network, UUID file, int order) {
    UUID id = UUID.randomUUID();
    jdbc.update("INSERT INTO network_snapshots (id, network_id, file_id, snapshot_order) VALUES (?, ?, ?, ?)",
        id, network, file, order);
    return id;
  }

  private List<String> order(UUID network) {
    return jdbc.queryForList(
        "SELECT f.file_name FROM network_snapshots s JOIN files f ON f.id = s.file_id"
            + " WHERE s.network_id = ? ORDER BY s.snapshot_order", String.class, network);
  }

  @Test
  void aCaptureOnAWrongClockMovesToWhereItsTimeSays_andGoesBackWhenCleared() {
    UUID net = UUID.randomUUID();
    jdbc.update("INSERT INTO networks (id, name) VALUES (?, ?)", net, "clock-" + net);
    UUID first = snapshot(net, file(5), 0);
    snapshot(net, file(12), 1);
    // Added the app's way: it starts with no time set by hand, and its added-at stamp.
    NetworkSnapshotDto added = snapshots.addSnapshot(net, file(19), null);
    assertThat(added.isStartTimeOverridden()).isFalse();
    assertThat(added.getStartTime()).isEqualTo(LocalDateTime.of(2026, 1, 19, 9, 0));
    assertThat(added.getAddedAt()).isNotNull();

    // Its clock was a month behind: it was really taken on the 26th, after the others.
    NetworkSnapshotDto moved = snapshots.setStartTime(net, first, Instant.parse("2026-01-26T09:00:00Z"));
    assertThat(order(net)).containsExactly("week12.pcap", "week19.pcap", "week5.pcap");
    assertThat(moved.getSnapshotOrder()).isEqualTo(2);
    assertThat(moved.isStartTimeOverridden()).isTrue();
    assertThat(moved.getStartTime()).isEqualTo(LocalDateTime.of(2026, 1, 26, 9, 0));
    assertThat(moved.getEndTime()).isEqualTo(LocalDateTime.of(2026, 1, 26, 10, 0));
    assertThat(moved.getCapturedStartTime()).isEqualTo(LocalDateTime.of(2026, 1, 5, 9, 0));

    NetworkSnapshotDto back = snapshots.setStartTime(net, first, null);
    assertThat(order(net)).containsExactly("week5.pcap", "week12.pcap", "week19.pcap");
    assertThat(back.isStartTimeOverridden()).isFalse();
    assertThat(back.getStartTime()).isEqualTo(LocalDateTime.of(2026, 1, 5, 9, 0));
  }
}
