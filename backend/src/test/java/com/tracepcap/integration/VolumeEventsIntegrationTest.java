package com.tracepcap.integration;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.monitor.service.VolumeEventStore;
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

/** A network's volume-spike events (#429), reconciled across its snapshots. */
@SpringBootTest
@Testcontainers
class VolumeEventsIntegrationTest {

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
  @Autowired private VolumeEventStore store;

  private UUID file(int day) {
    UUID file = UUID.randomUUID();
    jdbc.update(
        "INSERT INTO files (id, file_name, file_size, minio_path, uploaded_at, status, start_time, end_time)"
            + " VALUES (?, ?, 1, ?, ?, 'COMPLETED', ?, ?)",
        file, "week" + day + ".pcap", "f.pcap", LocalDateTime.now(),
        LocalDateTime.of(2026, 1, day, 9, 0), LocalDateTime.of(2026, 1, day, 10, 0));
    return file;
  }

  private void conv(UUID file, String client, String server, long up, long down) {
    jdbc.update(
        "INSERT INTO conversations (id, file_id, src_ip, src_port, dst_ip, dst_port, protocol, initiator_ip,"
            + " start_time, end_time, packet_count, total_bytes, bytes_src_to_dst, bytes_dst_to_src)"
            + " VALUES (?, ?, ?, 40000, ?, 443, 'TCP', ?, ?, ?, 10, ?, ?, ?)",
        UUID.randomUUID(), file, client, server, client, LocalDateTime.of(2026, 1, 1, 0, 0),
        LocalDateTime.of(2026, 1, 1, 0, 1), up + down, up, down);
  }

  private UUID snapshot(UUID network, UUID file, int order) {
    UUID id = UUID.randomUUID();
    jdbc.update("INSERT INTO network_snapshots (id, network_id, file_id, snapshot_order) VALUES (?, ?, ?, ?)",
        id, network, file, order);
    return id;
  }

  private List<Map<String, Object>> spikes(UUID snapshot) {
    return jdbc.queryForList(
        "SELECT id, entity_key, severity, reviewed, CAST(new_value AS text) AS v FROM network_change_events"
            + " WHERE to_snapshot_id = ? AND change_type = 'VOLUME_SPIKE'", snapshot);
  }

  @Test
  void anUploadFarAboveItsUsualIsFlaggedInItsSnapshot_keepsItsReview_andFollowsTheSettings() {
    long mb = 1_048_576;
    UUID w1 = file(5), w2 = file(12), w3 = file(19), w4 = file(26);
    for (UUID w : List.of(w1, w2, w3)) conv(w, "10.0.0.5", "93.184.216.34", 2 * mb, 3 * mb);
    conv(w4, "10.0.0.5", "93.184.216.34", 40 * mb, 3 * mb);

    UUID net = UUID.randomUUID();
    jdbc.update("INSERT INTO networks (id, name) VALUES (?, ?)", net, "vol-" + net);
    UUID s1 = snapshot(net, w1, 0), s2 = snapshot(net, w2, 1), s3 = snapshot(net, w3, 2), s4 = snapshot(net, w4, 3);

    store.reconcile(net);
    assertThat(spikes(s1)).isEmpty();
    assertThat(spikes(s3)).isEmpty();
    List<Map<String, Object>> four = spikes(s4);
    assertThat(four).singleElement().satisfies(e -> {
      assertThat(e.get("entity_key")).isEqualTo("10.0.0.5");
      assertThat(e.get("severity")).isEqualTo("WARNING");
      assertThat((String) e.get("v")).contains("\"lens\": \"sent\"").contains("20×");
    });

    jdbc.update("UPDATE network_change_events SET reviewed = true WHERE id = ?", four.get(0).get("id"));
    store.reconcile(net);
    assertThat(spikes(s4)).singleElement().satisfies(e -> assertThat(e.get("reviewed")).isEqualTo(true));

    jdbc.update("UPDATE networks SET volume_spike_ratio = 50 WHERE id = ?", net);
    store.reconcile(net);
    assertThat(spikes(s4)).isEmpty();
  }
}
