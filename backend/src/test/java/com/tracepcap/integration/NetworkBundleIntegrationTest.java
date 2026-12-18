package com.tracepcap.integration;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.tracepcap.monitor.service.NetworkBundleService;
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

/** #482: a network exported as a bundle imports onto a deployment as a new network. */
@SpringBootTest
@Testcontainers
class NetworkBundleIntegrationTest {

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
  @Autowired private NetworkBundleService bundles;

  private UUID rule(String scope, UUID network, String name) {
    UUID id = UUID.randomUUID();
    jdbc.update("INSERT INTO detection_rules (id, scope, network_id, name, severity, enabled, match_criteria,"
        + " payload_contains, payload_regex, match_all, version, created_at, created_by, updated_at, updated_by)"
        + " VALUES (?, ?, ?, ?, 'high', true, '{}'::jsonb, '[]'::jsonb, '[]'::jsonb, false, 1, now(), 'ana', now(), 'ana')",
        id, scope, network, name);
    return id;
  }

  private int count(String table, UUID network) {
    return jdbc.queryForObject("SELECT count(*) FROM " + table + " WHERE network_id = ?", Integer.class, network);
  }

  @Test
  void aNetworkRoundTripsAsANewOne_withItsRulesRemapped() {
    UUID net = UUID.randomUUID();
    String name = "bundle-" + net;
    jdbc.update("INSERT INTO networks (id, name, description, inactivity_mode, inactivity_threshold, volume_spike_ratio)"
        + " VALUES (?, ?, 'HQ office', 'SNAPSHOTS', 4, 5.0)", net, name);
    jdbc.update("INSERT INTO baseline_definitions (network_id, entry_type, entity_key, entity_value) VALUES (?, 'GATEWAY', '10.0.0.1', 'aa:bb:cc:00:00:01')", net);
    jdbc.update("INSERT INTO subnet_definitions (cidr, label, source, confirmed, created_at, updated_at, network_id, hidden)"
        + " VALUES ('10.0.0.0/24', 'Office LAN', 'MANUAL', true, now(), now(), ?, false)", net);
    jdbc.update("INSERT INTO device_links (network_id, mac_a, mac_b, decision, reason, actor) VALUES (?, 'da:00:00:00:00:01', 'da:00:00:00:00:02', 'same', 'one phone', 'ana')", net);
    jdbc.update("INSERT INTO network_external_events (network_id, event_time, title) VALUES (?, now(), 'Firewall change')", net);
    UUID local = rule("NETWORK", net, "Office beacon");
    UUID global = rule("GLOBAL", null, "Global rule");
    jdbc.update("INSERT INTO rule_suppressions (network_id, rule_id, created_at, created_by) VALUES (?, ?, now(), 'ana')", net, local);
    jdbc.update("INSERT INTO rule_suppressions (network_id, rule_id, created_at, created_by) VALUES (?, ?, now(), 'ana')", net, global);
    UUID gone = rule("GLOBAL", null, "Gone on the target");
    jdbc.update("INSERT INTO rule_suppressions (network_id, rule_id, created_at, created_by) VALUES (?, ?, now(), 'ana')", net, gone);

    ObjectNode bundle = bundles.export(net);
    assertThat(bundle.path("format").asText()).isEqualTo(NetworkBundleService.FORMAT);
    // A column this deployment doesn't have (a newer version's) is ignored.
    ((ObjectNode) bundle.path("tables").path("subnet_definitions").get(0)).put("colour_from_the_future", "teal");
    // One suppressed rule isn't on "the target". (By id: the bundle's row order isn't defined.)
    String goneRule = gone.toString();
    jdbc.update("DELETE FROM rule_suppressions WHERE rule_id = ?", gone);
    jdbc.update("DELETE FROM detection_rules WHERE id = ?", gone);

    var result = bundles.importBundle(bundle);
    UUID copy = result.networkId();
    assertThat(copy).isNotEqualTo(net);
    assertThat(result.name()).as("the name was taken").isEqualTo(name + " (imported)");
    assertThat(jdbc.queryForObject("SELECT description FROM networks WHERE id = ?", String.class, copy)).isEqualTo("HQ office");
    assertThat(jdbc.queryForObject("SELECT inactivity_threshold FROM networks WHERE id = ?", Integer.class, copy)).isEqualTo(4);
    assertThat(count("baseline_definitions", copy)).isEqualTo(1);
    assertThat(jdbc.queryForObject("SELECT label FROM subnet_definitions WHERE network_id = ?", String.class, copy)).isEqualTo("Office LAN");
    assertThat(count("device_links", copy)).isEqualTo(1);
    assertThat(count("network_external_events", copy)).isEqualTo(1);

    UUID newRule = jdbc.queryForObject("SELECT id FROM detection_rules WHERE network_id = ?", UUID.class, copy);
    assertThat(newRule).isNotEqualTo(local);
    var suppressed = jdbc.queryForList("SELECT rule_id FROM rule_suppressions WHERE network_id = ?", UUID.class, copy);
    assertThat(suppressed).containsExactlyInAnyOrder(newRule, global);
    assertThat(result.skipped()).singleElement().asString().contains(goneRule);
    assertThat(count("subnet_definitions", net)).as("the original is untouched").isEqualTo(1);

    assertThat(bundles.importBundle(bundle).name()).isEqualTo(name + " (imported 2)");
  }

  @Test
  void somethingElseIsRefused() {
    var notABundle = new com.fasterxml.jackson.databind.ObjectMapper().createObjectNode().put("format", "other");
    org.assertj.core.api.Assertions.assertThatThrownBy(() -> bundles.importBundle(notABundle))
        .isInstanceOf(IllegalArgumentException.class);
  }

  private UUID capture(String name, int day, String status) {
    UUID file = UUID.randomUUID();
    jdbc.update("INSERT INTO files (id, file_name, file_size, minio_path, uploaded_at, status, start_time, end_time)"
        + " VALUES (?, ?, 100, 'f.pcap', now(), ?, ?, ?)", file, name, status,
        LocalDateTime.of(2026, 2, day, 9, 0), LocalDateTime.of(2026, 2, day, 10, 0));
    return file;
  }

  @Test
  void withCaptures_itsSnapshotsComeBackWithWhatWasRecordedOnThem() {
    UUID net = UUID.randomUUID();
    jdbc.update("INSERT INTO networks (id, name) VALUES (?, ?)", net, "caps-" + net);
    UUID week1 = capture("week1.pcap", 1, "COMPLETED"), week2 = capture("week2.pcap", 8, "COMPLETED");
    jdbc.update("INSERT INTO network_snapshots (id, network_id, file_id, snapshot_order, is_baseline, context, notes)"
        + " VALUES (?, ?, ?, 0, true, 'After the firewall change', 'Quiet week')", UUID.randomUUID(), net, week1);
    UUID s2 = UUID.randomUUID();
    jdbc.update("INSERT INTO network_snapshots (id, network_id, file_id, snapshot_order) VALUES (?, ?, ?, 1)", s2, net, week2);
    jdbc.update("INSERT INTO network_annotations (network_id, snapshot_id, body) VALUES (?, ?, 'Printer moved')", net, s2);
    jdbc.update("INSERT INTO snapshot_subnet_overrides (snapshot_id, cidr, label, inherited) VALUES (?, '10.9.0.0/24', 'Lab', false)", s2);
    jdbc.update("INSERT INTO node_roles (file_id, entity_type, entity_key, role_label, origin, llm_suggested, confirmed_by_human,"
        + " created_at, updated_at) VALUES (?, 'IP', '10.9.0.7', 'Till', 'MANUAL', false, true, now(), now())", week2);

    ObjectNode bundle = bundles.prepareWithCaptures(net);
    assertThat(bundle.path("snapshots")).hasSize(2);
    assertThat(bundle.path("snapshots").get(1).path("capture").asText()).isEqualTo("captures/002-week2.pcap");

    // "Uploaded" on the target: new captures. The second one isn't analysed yet.
    UUID t1 = capture("week1.pcap", 1, "COMPLETED"), t2 = capture("week2.pcap", 8, "PROCESSING");
    ((ObjectNode) bundle.path("snapshots").get(0)).put("fileId", t1.toString());
    ((ObjectNode) bundle.path("snapshots").get(1)).put("fileId", t2.toString());
    int before = jdbc.queryForObject("SELECT count(*) FROM networks", Integer.class);
    org.assertj.core.api.Assertions.assertThatThrownBy(() -> bundles.importBundle(bundle))
        .hasMessageContaining("week2.pcap").hasMessageContaining("finished analysing");
    assertThat(jdbc.queryForObject("SELECT count(*) FROM networks", Integer.class)).as("nothing made").isEqualTo(before);

    jdbc.update("UPDATE files SET status = 'COMPLETED' WHERE id = ?", t2);
    // A label already on the capture (carried as it was added) gives way to the bundle's.
    jdbc.update("INSERT INTO node_roles (file_id, entity_type, entity_key, role_label, origin, llm_suggested, confirmed_by_human,"
        + " created_at, updated_at) VALUES (?, 'IP', '10.9.0.7', 'Old guess', 'MANUAL', true, false, now(), now())", t2);
    var result = bundles.importBundle(bundle);
    UUID copy = result.networkId();
    assertThat(result.imported()).containsEntry("snapshots", 2).containsEntry("snapshot_notes", 1).containsEntry("role_labels", 1);

    var snaps = jdbc.queryForList("SELECT file_id, snapshot_order, is_baseline, context, notes FROM network_snapshots"
        + " WHERE network_id = ? ORDER BY snapshot_order", copy);
    assertThat(snaps).extracting(m -> m.get("file_id")).containsExactly(t1, t2);
    assertThat(snaps.get(0).get("is_baseline")).isEqualTo(true);
    assertThat(snaps.get(0).get("context")).isEqualTo("After the firewall change");
    assertThat(snaps.get(0).get("notes")).isEqualTo("Quiet week");
    UUID newS2 = jdbc.queryForObject("SELECT id FROM network_snapshots WHERE network_id = ? AND file_id = ?", UUID.class, copy, t2);
    assertThat(jdbc.queryForObject("SELECT body FROM network_annotations WHERE snapshot_id = ?", String.class, newS2)).isEqualTo("Printer moved");
    assertThat(jdbc.queryForObject("SELECT label FROM snapshot_subnet_overrides WHERE snapshot_id = ? AND NOT inherited", String.class, newS2)).isEqualTo("Lab");
    assertThat(jdbc.queryForObject("SELECT role_label FROM node_roles WHERE file_id = ? AND entity_key = '10.9.0.7'", String.class, t2)).isEqualTo("Till");
  }
}
