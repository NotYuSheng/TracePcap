package com.tracepcap.integration;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.conversation.service.ConversationActivityService;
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

/** A conversation's traffic over its own time (#430), from its packets. */
@SpringBootTest
@Testcontainers
class ConversationActivityIntegrationTest {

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
  @Autowired private ConversationActivityService activity;
  @Autowired private com.tracepcap.analysis.spi.PacketPartitions partitions;

  @Test
  void packetsLandInTheirBuckets_eachWay_andEmptyStretchesStayEmpty() {
    UUID file = UUID.randomUUID();
    LocalDateTime t0 = LocalDateTime.of(2026, 1, 1, 9, 0);
    jdbc.update("INSERT INTO files (id, file_name, file_size, minio_path, uploaded_at, status, start_time, end_time)"
        + " VALUES (?, 'a.pcap', 1, 'a', ?, 'COMPLETED', ?, ?)", file, LocalDateTime.now(), t0, t0.plusSeconds(100));
    partitions.ensurePartition(file); // packets are partitioned by capture, as analysis makes them
    UUID conv = UUID.randomUUID();
    jdbc.update("INSERT INTO conversations (id, file_id, src_ip, src_port, dst_ip, dst_port, protocol, initiator_ip,"
        + " start_time, end_time, packet_count, total_bytes) VALUES (?, ?, '10.0.0.5', 40000, '1.2.3.4', 443, 'TCP',"
        + " '10.0.0.5', ?, ?, 3, 1300)", conv, file, t0, t0.plusSeconds(100));
    Object[][] packets = {{0, "10.0.0.5", 40000, 100}, {50, "1.2.3.4", 443, 1000}, {99, "10.0.0.5", 40000, 200}};
    long n = 1;
    for (Object[] p : packets) {
      jdbc.update("INSERT INTO packets (id, file_id, conversation_id, packet_number, timestamp, src_ip, src_port, dst_ip,"
          + " dst_port, protocol, packet_size) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'TCP', ?)",
          UUID.randomUUID(), file, conv, n++, t0.plusSeconds((Integer) p[0]), p[1], p[2],
          p[1].equals("10.0.0.5") ? "1.2.3.4" : "10.0.0.5", p[1].equals("10.0.0.5") ? 443 : 40000, p[3]);
    }

    var a = activity.activity(conv, 10);
    assertThat(a.bucketMs()).isEqualTo(10_000);
    assertThat(a.buckets()).hasSize(10);
    assertThat(a.buckets().get(0).sent()).isEqualTo(100);
    assertThat(a.buckets().get(5).received()).isEqualTo(1000);
    assertThat(a.buckets().get(9).sent()).isEqualTo(200);
    assertThat(a.buckets().get(3).packets()).isZero();
    assertThat(a.packetsStored()).isEqualTo(3);
    assertThat(a.packetCount()).isEqualTo(3);
  }
}
