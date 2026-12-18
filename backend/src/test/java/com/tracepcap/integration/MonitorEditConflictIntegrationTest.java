package com.tracepcap.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.tracepcap.common.exception.StaleEditException;
import com.tracepcap.monitor.dto.NetworkSettingsDto;
import com.tracepcap.monitor.dto.PatchSnapshotRequest;
import com.tracepcap.monitor.dto.UpdateNetworkRequest;
import com.tracepcap.monitor.service.NetworkService;
import com.tracepcap.monitor.service.SnapshotService;
import java.time.LocalDateTime;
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

/** Two people editing one network: a save from a stale copy is refused, not silently applied (#444). */
@SpringBootTest
@Testcontainers
class MonitorEditConflictIntegrationTest {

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
  @Autowired private NetworkService networks;
  @Autowired private SnapshotService snapshots;

  private static UpdateNetworkRequest rename(String name, Long version) {
    UpdateNetworkRequest r = new UpdateNetworkRequest();
    r.setName(name);
    r.setEditVersion(version);
    return r;
  }

  @Test
  void aSaveFromAStaleCopy_isRefused_aCurrentOneGoesThrough_andNoVersionMeansNoCheck() {
    UUID net = UUID.randomUUID();
    jdbc.update("INSERT INTO networks (id, name) VALUES (?, ?)", net, "HQ-" + net);

    // Alice and Bob both open the network at version 0. Alice saves first.
    var alice = networks.updateNetwork(net, rename("HQ (Alice)", 0L));
    assertThat(alice.getEditVersion()).isEqualTo(1);
    assertThatThrownBy(() -> networks.updateNetwork(net, rename("HQ (Bob)", 0L)))
        .isInstanceOf(StaleEditException.class)
        .hasMessageContaining("changed by someone else");
    assertThat(networks.getNetwork(net).getName()).as("Alice's save stands").isEqualTo("HQ (Alice)");
    // Bob reloads (version 1) and saves again: fine.
    assertThat(networks.updateNetwork(net, rename("HQ (Bob)", 1L)).getName()).isEqualTo("HQ (Bob)");
    // An API client sending no version isn't checked.
    assertThat(networks.updateNetwork(net, rename("HQ", null)).getEditVersion()).isEqualTo(3);

    // Settings share the network's version.
    NetworkSettingsDto stale = networks.getSettings(net);
    stale.setEditVersion(0L);
    stale.setInactivityThreshold(5);
    assertThatThrownBy(() -> networks.updateSettings(net, stale)).isInstanceOf(StaleEditException.class);
    NetworkSettingsDto current = networks.getSettings(net);
    current.setInactivityThreshold(5);
    assertThat(networks.updateSettings(net, current).getEditVersion()).isEqualTo(4);
    // Saving the same settings again changes nothing, so it doesn't make others' copies stale.
    NetworkSettingsDto same = networks.getSettings(net);
    assertThat(networks.updateSettings(net, same).getEditVersion()).isEqualTo(4);
  }

  @Test
  void aSnapshotsNotesConflict_butBackgroundWritesNeverMakeACopyStale() {
    UUID net = UUID.randomUUID(), file = UUID.randomUUID(), snap = UUID.randomUUID();
    jdbc.update("INSERT INTO networks (id, name) VALUES (?, ?)", net, "Lab-" + net);
    jdbc.update("INSERT INTO files (id, file_name, file_size, minio_path, uploaded_at, status) VALUES (?, 'w1.pcap', 1, 'w1', ?, 'COMPLETED')",
        file, LocalDateTime.now());
    jdbc.update("INSERT INTO network_snapshots (id, network_id, file_id, snapshot_order) VALUES (?, ?, ?, 0)", snap, net, file);

    // Background work rewrites the row (a renumbering, a technique read): no edit, no bump.
    jdbc.update("UPDATE network_snapshots SET snapshot_order = 0, attack_recorded_at = now() WHERE id = ?", snap);

    PatchSnapshotRequest first = new PatchSnapshotRequest();
    first.setNotes("Taken during the outage");
    first.setEditVersion(0L);
    assertThat(snapshots.patchSnapshot(net, snap, first).getEditVersion()).isEqualTo(1);

    PatchSnapshotRequest stale = new PatchSnapshotRequest();
    stale.setNotes("Weekly capture");
    stale.setEditVersion(0L);
    assertThatThrownBy(() -> snapshots.patchSnapshot(net, snap, stale)).isInstanceOf(StaleEditException.class);
    assertThat(jdbc.queryForObject("SELECT notes FROM network_snapshots WHERE id = ?", String.class, snap))
        .isEqualTo("Taken during the outage");
  }
}
