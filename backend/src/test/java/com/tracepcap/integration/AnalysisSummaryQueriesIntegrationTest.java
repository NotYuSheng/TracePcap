package com.tracepcap.integration;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.analysis.repository.ConversationRepository;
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

/**
 * The analysis summary's sums and lists, counted in the database rather than over every
 * conversation entity of the file (#1377).
 */
@SpringBootTest
@Testcontainers
class AnalysisSummaryQueriesIntegrationTest {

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
  @Autowired private ConversationRepository conversations;

  private UUID file() {
    UUID file = UUID.randomUUID();
    jdbc.update(
        "INSERT INTO files (id, file_name, file_size, minio_path, uploaded_at, status) VALUES (?, ?, 1, ?, ?, 'COMPLETED')",
        file, "f.pcap", "f.pcap", LocalDateTime.now());
    return file;
  }

  private void conv(UUID file, String src, int srcPort, String dst, int dstPort, int minute,
      String app, String category, String tshark, long packets, long bytes, String[] risks,
      String[] custom) {
    jdbc.update(
        "INSERT INTO conversations (id, file_id, src_ip, src_port, dst_ip, dst_port, protocol,"
            + " start_time, end_time, app_name, category, tshark_protocol, packet_count, total_bytes,"
            + " flow_risks, custom_signatures)"
            + " VALUES (?, ?, ?, ?, ?, ?, 'TCP', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        UUID.randomUUID(), file, src, srcPort, dst, dstPort,
        LocalDateTime.of(2026, 1, 1, 0, minute), LocalDateTime.of(2026, 1, 1, 0, minute + 1),
        app, category, tshark, packets, bytes, risks, custom);
  }

  @Test
  void sumsListsAndEndpointsMatchWhatTheEntitiesWouldHaveGiven() {
    UUID file = file();
    UUID other = file();
    conv(file, "10.0.0.1", 5000, "10.0.0.2", 443, 3, "TLS", "Web", "TLSv1.2", 10, 1000, null, null);
    conv(file, "10.0.0.1", 5001, "10.0.0.3", 53, 1, "DNS", "Network", "DNS", 2, 100,
        new String[] {"risky"}, new String[] {"rule-b", "rule-a"});
    conv(file, "10.0.0.2", 6000, "10.0.0.1", 22, 2, "TLS", "Web", "", 5, 500, new String[] {}, new String[] {"rule-a", null});
    conv(file, "10.0.0.4", 7000, "10.0.0.1", 80, 4, " ", "\t", "\n", 1, 10, null, null);
    conv(other, "10.9.9.9", 1, "10.9.9.8", 2, 0, "TLS", "Web", "TLS", 99, 9999, new String[] {"x"}, new String[] {"z"});

    assertThat(conversations.sumTrafficByApp(file))
        .extracting(r -> List.of(r[0], ((Number) r[1]).longValue(), ((Number) r[2]).longValue()))
        .containsExactly(List.of("DNS", 2L, 100L), List.of("TLS", 15L, 1500L));
    assertThat(conversations.sumTrafficByCategory(file))
        .extracting(r -> List.of(r[0], ((Number) r[1]).longValue(), ((Number) r[2]).longValue()))
        .containsExactlyInAnyOrder(List.of("Network", 2L, 100L), List.of("Web", 15L, 1500L));
    assertThat(conversations.findDistinctTsharkProtocols(file)).containsExactlyInAnyOrder("TLSv1.2", "DNS");
    // An empty array is no signal: only the DNS conversation and the one with rule-a count.
    assertThat(conversations.countWithSecuritySignals(file)).isEqualTo(2);
    assertThat(conversations.findTriggeredCustomRules(file)).containsExactly("rule-a", "rule-b");
    assertThat(conversations.countByFileId(file)).isEqualTo(4);

    // Each address once, with the port of its earliest conversation.
    assertThat(conversations.findEndpointsByFileId(file))
        .extracting(r -> List.of(r[0], ((Number) r[1]).intValue()))
        .containsExactlyInAnyOrder(
            List.of("10.0.0.1", 5001), List.of("10.0.0.2", 6000), List.of("10.0.0.3", 53),
            List.of("10.0.0.4", 7000));
  }
}
