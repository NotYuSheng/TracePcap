package com.tracepcap.integration;

import static org.assertj.core.api.Assertions.assertThat;
import javax.sql.DataSource;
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
 * V120 (#452): {@code ids_alerts_risky} applies the same rule in SQL as IdsAlertLookup.isRisk, so the
 * "has risks" filters agree with the map and the traffic groups.
 */
@SpringBootTest
@Testcontainers
class IdsAlertsRiskyIntegrationTest {

  @Container
  static final PostgreSQLContainer<?> POSTGRES =
      new PostgreSQLContainer<>(DockerImageName.parse("postgres:15-alpine"));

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

  private boolean risky(String... alerts) {
    String array = alerts.length == 0 ? "ARRAY[]::text[]"
        : "ARRAY[" + String.join(",", java.util.Collections.nCopies(alerts.length, "?")) + "]::text[]";
    return Boolean.TRUE.equals(jdbc.queryForObject("SELECT ids_alerts_risky(" + array + ")", Boolean.class,
        (Object[]) alerts));
  }

  @Test
  void severityOneOrTwoIsARisk_threeAndAboveIsNot_unknownIs() {
    assertThat(risky("ET MALWARE STRRAT CnC Checkin (sid:2030358 sev:1)")).isTrue();
    assertThat(risky("ET SCAN Nmap (sid:1 sev:2)")).isTrue();
    assertThat(risky("ET POLICY curl User-Agent (sid:2013028 sev:3)")).isFalse();
    assertThat(risky("Custom (sid:9 sev:4)")).isFalse();
    assertThat(risky("Custom (sid:9 sev:12)")).isFalse();
    assertThat(risky("No severity given")).isTrue();
    assertThat(risky("ET POLICY curl (sid:1 sev:3)", "ET MALWARE X (sid:2 sev:1)")).isTrue();
    assertThat(risky()).isFalse();
    assertThat(jdbc.queryForObject("SELECT ids_alerts_risky(NULL)", Boolean.class)).isFalse();
  }
}
