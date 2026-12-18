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
    jdbc.update("INSERT INTO rule_suppressions (network_id, rule_id, created_at, created_by) VALUES (?, ?, now(), 'ana')", net,
        rule("GLOBAL", null, "Gone on the target"));

    ObjectNode bundle = bundles.export(net);
    assertThat(bundle.path("format").asText()).isEqualTo(NetworkBundleService.FORMAT);
    // A column this deployment doesn't have (a newer version's) is ignored.
    ((ObjectNode) bundle.path("tables").path("subnet_definitions").get(0)).put("colour_from_the_future", "teal");
    // The third suppression's rule isn't on "the target".
    String goneRule = bundle.path("tables").path("rule_suppressions").get(2).path("rule_id").asText();
    jdbc.update("DELETE FROM rule_suppressions WHERE rule_id = ?", UUID.fromString(goneRule));
    jdbc.update("DELETE FROM detection_rules WHERE id = ?", UUID.fromString(goneRule));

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
}
