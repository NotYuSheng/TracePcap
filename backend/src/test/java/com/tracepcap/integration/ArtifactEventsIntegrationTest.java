package com.tracepcap.integration;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.monitor.service.ArtifactEventStore;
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

/** A network's new-artifact events (#1536): per-item where it matters, one INFO roll-up per kind. */
@SpringBootTest
@Testcontainers
class ArtifactEventsIntegrationTest {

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
  @Autowired private ArtifactEventStore store;

  private UUID file(int day) {
    UUID file = UUID.randomUUID();
    jdbc.update(
        "INSERT INTO files (id, file_name, file_size, minio_path, uploaded_at, status, start_time, end_time)"
            + " VALUES (?, ?, 1, ?, ?, 'COMPLETED', ?, ?)",
        file, "week" + day + ".pcap", "f.pcap", LocalDateTime.now(),
        LocalDateTime.of(2026, 1, day, 9, 0), LocalDateTime.of(2026, 1, day, 10, 0));
    return file;
  }

  private void conv(UUID file, String client, String server, String host, String subject, String issuer, String[] agents) {
    jdbc.update(
        "INSERT INTO conversations (id, file_id, src_ip, src_port, dst_ip, dst_port, protocol, initiator_ip,"
            + " start_time, end_time, packet_count, total_bytes, hostname, tls_version, tls_subject, tls_issuer,"
            + " tls_not_before, tls_not_after, tls_self_signed, http_user_agents)"
            + " VALUES (?, ?, ?, 1000, ?, 443, 'TCP', ?, ?, ?, 2, 100, ?, ?, ?, ?, ?, ?, ?, ?)",
        UUID.randomUUID(), file, client, server, client, LocalDateTime.of(2026, 1, 1, 0, 0),
        LocalDateTime.of(2026, 1, 1, 0, 1), host, subject == null ? null : "TLSv1.2", subject, issuer,
        subject == null ? null : LocalDateTime.of(2025, 1, 1, 0, 0),
        subject == null ? null : LocalDateTime.of(2027, 1, 1, 0, 0),
        subject != null && subject.equals(issuer), agents);
  }

  private UUID snapshot(UUID network, UUID file, int order) {
    UUID id = UUID.randomUUID();
    jdbc.update("INSERT INTO network_snapshots (id, network_id, file_id, snapshot_order) VALUES (?, ?, ?, ?)",
        id, network, file, order);
    return id;
  }

  private List<Map<String, Object>> events(UUID snapshot) {
    return jdbc.queryForList(
        "SELECT id, change_type, entity_key, severity, reviewed, CAST(new_value AS text) AS v FROM network_change_events"
            + " WHERE to_snapshot_id = ? AND change_type IN ('ARTIFACT_NEW', 'ARTIFACTS_NEW') ORDER BY change_type, entity_key",
        snapshot);
  }

  @Test
  void eachSnapshotGetsWhatItRevealedFirst_tieredAndRolledUp_andAReconcileKeepsReviews() {
    UUID w1 = file(5), w2 = file(12), w3 = file(19);
    conv(w1, "10.0.0.5", "93.184.216.34", "a.example", "CN=a.example", "CN=Acme CA", new String[] {"Mozilla/5.0 Chrome/120"});
    conv(w2, "10.0.0.5", "93.184.216.34", "a.example", null, null, null);
    conv(w2, "10.0.0.6", "198.51.100.7", "b.example", null, null, null);
    conv(w2, "10.0.0.6", "198.51.100.8", "c.example", null, null, null);
    jdbc.update("INSERT INTO dns_query_log (file_id, server_ip, query_name, query_type, response_code, resolved_ips,"
        + " query_count, resolvable) VALUES (?, '10.0.0.53', 'xq7k.bad', 'A', 'NXDOMAIN', NULL, 3, false)", w2);
    jdbc.update("INSERT INTO extracted_files (id, file_id, filename, mime_type, file_size, sha256, minio_path,"
        + " extraction_method, scan_verdict, scan_detail, created_at) VALUES (?, ?, 'invoice.exe',"
        + " 'application/x-msdownload', 50, 'bb22', 'p', 'tshark_http', 'malicious', 'ClamAV: Win.Trojan.X', now())",
        UUID.randomUUID(), w2);
    jdbc.update("INSERT INTO captured_credentials (file_id, protocol, mechanism, client_ip, client_port, server_ip,"
        + " server_port, username, secret, outcome, anonymous, first_frame, seen, secret_kind)"
        + " VALUES (?, 'FTP', 'USER/PASS', '10.0.0.5', 40000, '10.0.0.21', 21, 'ben', 's3cret', 'ACCEPTED', false, 1, 1,"
        + " 'password')", w2);
    // Week 3: a different certificate on the server that showed CN=a.example, curl, a probed path.
    conv(w3, "10.0.0.5", "93.184.216.34", null, "CN=a.example", "CN=Evil Proxy CA", new String[] {"curl/8.4.0"});
    jdbc.update("INSERT INTO http_endpoint_log (file_id, server_ip, method, path, request_count, success_count,"
        + " client_error_count, server_error_count, top_status) VALUES (?, '10.0.0.80', 'POST', '/admin/login', 9, 0, 9, 0, 401)",
        w3);

    UUID net = UUID.randomUUID();
    jdbc.update("INSERT INTO networks (id, name) VALUES (?, ?)", net, "art-" + net);
    UUID s1 = snapshot(net, w1, 0), s2 = snapshot(net, w2, 1), s3 = snapshot(net, w3, 2);

    store.reconcile(net);

    assertThat(events(s1)).as("the first snapshot has nothing before it").isEmpty();

    List<Map<String, Object>> two = events(s2);
    assertThat(two).extracting(e -> e.get("change_type") + " " + e.get("severity") + " " + e.get("entity_key"))
        .containsExactly(
            "ARTIFACTS_NEW INFO websites",
            "ARTIFACT_NEW CRITICAL credential:FTP|10.0.0.21|21|ben|password",
            "ARTIFACT_NEW WARNING dns-name:xq7k.bad",
            "ARTIFACT_NEW CRITICAL file:bb22");
    assertThat((String) two.get(0).get("v")).contains("\"count\": 2").contains("b.example").doesNotContain("a.example");
    assertThat((String) two.get(3).get("v")).contains("ClamAV: Win.Trojan.X");

    List<Map<String, Object>> three = events(s3);
    assertThat(three).extracting(e -> e.get("change_type") + " " + e.get("severity") + " " + ((String) e.get("entity_key")).split(":")[0])
        .containsExactlyInAnyOrder(
            "ARTIFACT_NEW WARNING certificate",
            "ARTIFACT_NEW WARNING user-agent",
            "ARTIFACT_NEW WARNING web-request");
    String cert = three.stream().filter(e -> ((String) e.get("entity_key")).startsWith("certificate"))
        .map(e -> (String) e.get("v")).findFirst().orElseThrow();
    assertThat(cert).contains("\"reason\": \"changed\"").contains("93.184.216.34").contains("CN=Evil Proxy CA");

    // Reviewed, then reconciled again: nothing duplicated, the review kept.
    Object fileEvent = two.get(3).get("id");
    jdbc.update("UPDATE network_change_events SET reviewed = true WHERE id = ?", fileEvent);
    store.reconcile(net);
    assertThat(events(s2)).hasSize(4);
    assertThat(events(s3)).hasSize(3);
    assertThat(jdbc.queryForObject("SELECT reviewed FROM network_change_events WHERE id = ?", Boolean.class, fileEvent))
        .isTrue();
  }
}
