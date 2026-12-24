package com.tracepcap.integration;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.networkmap.NetworkMapEdits;
import com.tracepcap.networkmap.NetworkMapEditsService;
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

/** #649: in a monitored network, a snapshot without map edits of its own shows the latest earlier arrangement. */
@SpringBootTest
@Testcontainers
class NetworkMapCarryForwardIntegrationTest {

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
  @Autowired private NetworkMapEditsService maps;

  private UUID snapshot(UUID network, int order) {
    UUID file = UUID.randomUUID();
    jdbc.update("INSERT INTO files (id, file_name, file_size, minio_path, uploaded_at, status)"
        + " VALUES (?, ?, 1, 'f.pcap', ?, 'COMPLETED')", file, "week" + (order + 1) + ".pcap", LocalDateTime.now());
    jdbc.update("INSERT INTO network_snapshots (id, network_id, file_id, snapshot_order) VALUES (?, ?, ?, ?)",
        UUID.randomUUID(), network, file, order);
    return file;
  }

  private static NetworkMapEdits placing(String device, String group) {
    NetworkMapEdits e = NetworkMapEdits.empty();
    return new NetworkMapEdits(Map.of(device, group), e.groups(), e.names(), e.notes());
  }

  @Test
  void theArrangementCarriesToLaterSnapshots_untilOneHasItsOwnOrWasReset() {
    UUID net = UUID.randomUUID();
    jdbc.update("INSERT INTO networks (id, name) VALUES (?, ?)", net, "map-" + net);
    UUID w1 = snapshot(net, 0), w2 = snapshot(net, 1), w3 = snapshot(net, 2); // orders start at 0

    assertThat(maps.get(w2).carriedFrom()).as("nothing to carry yet").isNull();
    maps.save(w1, placing("10.0.0.5", "dmz"));

    var two = maps.get(w2);
    assertThat(two.edits().placements()).containsEntry("10.0.0.5", "dmz");
    assertThat(two.carriedFrom().fileId()).isEqualTo(w1);
    assertThat(two.carriedFrom().snapshot()).isEqualTo(1);
    assertThat(maps.get(w3).carriedFrom().fileId()).isEqualTo(w1);
    assertThat(maps.get(w1).carriedFrom()).as("its own").isNull();

    maps.save(w2, placing("10.0.0.5", "pci"));
    assertThat(maps.get(w3).carriedFrom().fileId()).as("the nearest earlier one").isEqualTo(w2);
    assertThat(maps.get(w3).edits().placements()).containsEntry("10.0.0.5", "pci");

    maps.reset(w3);
    assertThat(maps.get(w3).carriedFrom()).as("reset stays automatic").isNull();
    assertThat(maps.get(w3).edits()).isEqualTo(NetworkMapEdits.empty());
    jdbc.update("DELETE FROM networks WHERE id = ?", net);
  }
}
