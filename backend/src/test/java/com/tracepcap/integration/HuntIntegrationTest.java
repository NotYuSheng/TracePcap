package com.tracepcap.integration;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.hunt.HuntCatalog;
import com.tracepcap.hunt.HuntDefinition;
import com.tracepcap.hunt.HuntService;
import java.time.LocalDateTime;
import java.util.ArrayList;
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

/** Every hunt the catalogue allows runs on Postgres, and answers what was asked (#1491). */
@SpringBootTest
@Testcontainers
class HuntIntegrationTest {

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
  @Autowired private HuntService hunts;

  private UUID capture() {
    UUID file = UUID.randomUUID();
    jdbc.update("INSERT INTO files (id, file_name, file_size, minio_path, uploaded_at, status) VALUES (?, ?, 1, ?, ?,"
        + " 'COMPLETED')", file, "hunt.pcap", "f.pcap", LocalDateTime.now());
    LocalDateTime t = LocalDateTime.of(2026, 1, 1, 0, 0);
    for (String[] c : new String[][] {{"10.0.0.5", "93.184.216.34", "443", "900"}, {"10.0.0.5", "1.1.1.1", "443", "100"},
        {"10.0.0.6", "93.184.216.34", "443", "50"}, {"10.0.0.6", "10.0.0.53", "53", "10"}}) {
      jdbc.update("INSERT INTO conversations (id, file_id, src_ip, src_port, dst_ip, dst_port, protocol, initiator_ip,"
          + " start_time, end_time, packet_count, total_bytes, hostname, http_user_agents, duration_ms)"
          + " VALUES (?, ?, ?, 40000, ?, ?, 'TCP', ?, ?, ?, 2, ?, 'a.example', ?, 1000)",
          UUID.randomUUID(), file, c[0], c[1], Integer.parseInt(c[2]), c[0], t, t, Long.parseLong(c[3]),
          new String[] {"curl/8.4.0"});
    }
    jdbc.update("INSERT INTO dns_query_log (file_id, server_ip, query_name, query_type, response_code, query_count,"
        + " resolvable) VALUES (?, '10.0.0.53', 'a.example', 'A', 'NOERROR', 7, true)", file);
    jdbc.update("INSERT INTO http_endpoint_log (file_id, server_ip, method, path, request_count, success_count,"
        + " client_error_count, server_error_count, top_status) VALUES (?, '10.0.0.80', 'GET', '/', 3, 3, 0, 0, 200)", file);
    UUID first = jdbc.queryForObject("SELECT id FROM conversations WHERE file_id = ? LIMIT 1", UUID.class, file);
    jdbc.update("INSERT INTO ids_alerts (id, file_id, conversation_id, alert_time, src_ip, dst_ip, dst_port, sid,"
        + " signature, category, severity) VALUES (?, ?, ?, ?, '10.0.0.5', '93.184.216.34', 443, 1, 'ET TEST', 'Misc', 2)",
        UUID.randomUUID(), file, first, t);
    return file;
  }

  @Test
  void topTalkersTo443ByBytes() {
    UUID file = capture();
    var r = hunts.run(file, new HuntDefinition("conversations",
        List.of(new HuntDefinition.Filter("dstPort", "eq", "443"), new HuntDefinition.Filter("srcIp", "inCidr", "10.0.0.0/8")),
        List.of("srcIp"), List.of("bytes", "count"), "bytes", "desc", 10));
    assertThat(r.rows()).hasSize(2);
    assertThat(r.rows().get(0)).containsExactly("10.0.0.5", new java.math.BigDecimal(1000), 2L);
    assertThat(r.rows().get(1).get(0)).isEqualTo("10.0.0.6");
    assertThat(r.truncated()).isFalse();
  }

  @Test
  void everyFieldGroupsAndEveryMeasureCounts_inEverySource() {
    UUID file = capture();
    for (HuntCatalog.Source s : HuntCatalog.sources()) {
      List<String> measures = new ArrayList<>(s.measures().keySet());
      for (int from = 0; from < measures.size(); from += 4) {
        List<String> chunk = measures.subList(from, Math.min(from + 4, measures.size()));
        for (String field : s.fields().keySet()) {
          var r = hunts.run(file, new HuntDefinition(s.key(), null, List.of(field), chunk, null, null, 5));
          assertThat(r.columns()).as(s.key() + " by " + field).hasSize(1 + chunk.size());
        }
      }
      // And each field filters with each operator its kind takes.
      for (HuntCatalog.Field f : s.fields().values()) {
        List<String[]> ops = switch (f.kind()) {
          case NUMBER -> List.of(new String[] {"eq", "1"}, new String[] {"gt", "0"}, new String[] {"lte", "9"});
          case BOOLEAN -> List.<String[]>of(new String[] {"eq", "true"}, new String[] {"ne", "false"});
          case ADDRESS -> List.of(new String[] {"eq", "10.0.0.5"}, new String[] {"inCidr", "10.0.0.0/8"},
              new String[] {"notInCidr", "fd00::/8"}, new String[] {"contains", "10."});
          case TEXT -> List.of(new String[] {"eq", "a"}, new String[] {"ne", "a"}, new String[] {"contains", "%_"},
              new String[] {"notContains", "x"});
        };
        for (String[] op : ops) {
          hunts.run(file, new HuntDefinition(s.key(), List.of(new HuntDefinition.Filter(f.key(), op[0], op[1]),
              new HuntDefinition.Filter(f.key(), "notEmpty", null)), null, List.of(measures.get(0)), null, null, 5));
        }
      }
    }
  }

  @Test
  void aSavedHuntRoundTrips() {
    var saved = hunts.create(new com.tracepcap.hunt.SavedHuntDto.Request("Top talkers",
        new HuntDefinition("conversations", null, List.of("srcIp"), List.of("bytes"), null, null, null)));
    assertThat(hunts.get(saved.id()).definition().groupBy()).containsExactly("srcIp");
    hunts.delete(saved.id());
    assertThat(hunts.list()).noneMatch(h -> h.id().equals(saved.id()));
  }
}
