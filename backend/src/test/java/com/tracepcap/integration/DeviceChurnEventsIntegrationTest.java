package com.tracepcap.integration;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.monitor.entity.DeviceLinkEntity;
import com.tracepcap.monitor.repository.DeviceLinkRepository;
import com.tracepcap.monitor.service.DeviceChurnResolver;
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

/** #648: a MAC hand-over an analyst linked as one device is reviewed, not a device arriving and leaving. */
@SpringBootTest
@Testcontainers
class DeviceChurnEventsIntegrationTest {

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
  @Autowired private DeviceChurnResolver resolver;
  @Autowired private DeviceLinkRepository links;

  private UUID snapshot(UUID network, int order) {
    UUID file = UUID.randomUUID();
    jdbc.update("INSERT INTO files (id, file_name, file_size, minio_path, uploaded_at, status)"
        + " VALUES (?, ?, 1, 'f.pcap', ?, 'COMPLETED')", file, "s" + order + ".pcap", LocalDateTime.now());
    UUID id = UUID.randomUUID();
    jdbc.update("INSERT INTO network_snapshots (id, network_id, file_id, snapshot_order) VALUES (?, ?, ?, ?)",
        id, network, file, order);
    return id;
  }

  private UUID event(UUID network, UUID to, String type, String mac, boolean reviewed, String notes) {
    UUID id = UUID.randomUUID();
    jdbc.update("INSERT INTO network_change_events (id, network_id, to_snapshot_id, change_type, entity_type,"
        + " entity_key, severity, reviewed, notes) VALUES (?, ?, ?, ?, 'DEVICE', ?, 'WARNING', ?, ?)",
        id, network, to, type, mac, reviewed, notes);
    return id;
  }

  private Map<String, Object> row(UUID id) {
    return jdbc.queryForMap("SELECT reviewed, notes, resolved_by_link FROM network_change_events WHERE id = ?", id);
  }

  @Test
  void aLinkedHandOverIsReviewed_andUndoingTheLinkReopensIt() {
    UUID net = UUID.randomUUID();
    jdbc.update("INSERT INTO networks (id, name) VALUES (?, ?)", net, "churn-" + net);
    UUID s1 = snapshot(net, 1), s2 = snapshot(net, 2), s3 = snapshot(net, 3);
    String oldMac = "da:00:00:00:00:01", newMac = "da:00:00:00:00:02";

    UUID arrived = event(net, s1, "MAC_ADDED", oldMac, false, null);          // the device's first arrival
    UUID left = event(net, s2, "MAC_REMOVED", oldMac.toUpperCase(), false, null);
    UUID cameBack = event(net, s3, "MAC_ADDED", newMac.replace(':', '-'), false, null);
    UUID other = event(net, s3, "MAC_ADDED", "02:11:22:33:44:55", false, null);
    UUID handled = event(net, s3, "MAC_REMOVED", newMac, true, "checked by hand");

    DeviceLinkEntity link = links.save(DeviceLinkEntity.builder().networkId(net).macA(oldMac).macB(newMac)
        .decision(DeviceLinkEntity.SAME).reason("same phone, private MAC").actor("ana").build());
    assertThat(resolver.reconcile(net)).isEqualTo(2);

    assertThat(row(left).get("reviewed")).isEqualTo(true);
    assertThat(row(cameBack).get("reviewed")).isEqualTo(true);
    assertThat((String) row(cameBack).get("notes")).contains("ana").contains("same phone");
    assertThat(row(arrived).get("reviewed")).as("its first arrival is real").isEqualTo(false);
    assertThat(row(other).get("reviewed")).isEqualTo(false);
    assertThat(row(handled).get("notes")).as("a person's review is left alone").isEqualTo("checked by hand");
    assertThat(resolver.reconcile(net)).as("idempotent").isZero();

    assertThat(resolver.reopen(link.getId())).isEqualTo(2);
    assertThat(row(left).get("reviewed")).isEqualTo(false);
    assertThat(row(cameBack).get("notes")).isNull();
    assertThat(row(handled).get("reviewed")).isEqualTo(true);
    jdbc.update("DELETE FROM networks WHERE id = ?", net);
  }
}
