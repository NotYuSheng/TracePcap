package com.tracepcap.integration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.tracepcap.analysis.service.CredentialResolverService;
import com.tracepcap.analysis.service.CredentialStore;
import com.tracepcap.analysis.service.HashResolverService;
import com.tracepcap.analysis.spi.CredentialLookup;
import com.tracepcap.artifacts.service.CredentialRevealService;
import com.tracepcap.common.dto.PagedResponse;
import com.tracepcap.common.exception.ForbiddenException;
import com.tracepcap.common.exception.ResourceNotFoundException;
import java.time.Instant;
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

/** Captured credentials: listed masked, searched never by secret, revealed only with the permission and audited (#1528). */
@SpringBootTest
@Testcontainers
class CredentialArtifactsIntegrationTest {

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
  @Autowired private CredentialStore store;
  @Autowired private CredentialRevealService reveal;
  @Autowired private com.tracepcap.monitor.service.NetworkArtifactService networkArtifacts;

  private UUID file() {
    UUID file = UUID.randomUUID();
    jdbc.update(
        "INSERT INTO files (id, file_name, file_size, minio_path, uploaded_at, status) VALUES (?, ?, 1, ?, ?, 'COMPLETED')",
        file, "f.pcap", "f.pcap", LocalDateTime.now());
    return file;
  }

  private static CredentialResolverService.Credential cred(String protocol, String user, String secret, String outcome,
      boolean anonymous, int count) {
    return new CredentialResolverService.Credential(protocol, "USER/PASS", "10.0.0.5", 40000, "10.0.0.21", 21, null,
        user, secret, outcome, anonymous, 7, Instant.parse("2026-01-01T00:00:00Z"), count);
  }

  @Test
  void listsMaskedWorkingFirstAndNeverSearchesTheSecret() {
    UUID f = file();
    store.replaceForFile(f, List.of(
        cred("FTP", "admin", "admin", CredentialResolverService.REFUSED, false, 3),
        cred("FTP", "anonymous", "guest@example.org", CredentialResolverService.ACCEPTED, true, 1),
        cred("FTP", "ftpuser", "s3cret!", CredentialResolverService.ACCEPTED, false, 1)), List.of());

    PagedResponse<CredentialLookup.Credential> page = store.credentials(f, null, 1, 50);
    assertThat(page.getTotal()).isEqualTo(3);
    assertThat(page.getData()).extracting(CredentialLookup.Credential::username)
        .as("worked first, a real account before an anonymous one").containsExactly("ftpuser", "anonymous", "admin");
    assertThat(page.getData()).allSatisfy(c -> assertThat(c.maskedSecret()).isEqualTo(CredentialLookup.MASK));
    assertThat(page.getData().get(0).firstSeen()).isEqualTo(Instant.parse("2026-01-01T00:00:00Z"));

    assertThat(store.credentials(f, "FTPUSER", 1, 50).getTotal()).isEqualTo(1);
    assertThat(store.credentials(f, "s3cret", 1, 50).getTotal()).as("the secret is not searchable").isZero();
    assertThat(store.count(f)).isEqualTo(3);

    store.replaceForFile(f, List.of(cred("POP3", "carol", "p", CredentialResolverService.UNKNOWN, false, 1)), List.of());
    assertThat(store.count(f)).as("re-analysis replaces the file's credentials").isEqualTo(1);
  }

  @Test
  void revealReturnsTheSecretAndAuditsWhoAndWhichButNotTheSecret() {
    UUID f = file();
    store.replaceForFile(f, List.of(cred("FTP", "ftpuser", "s3cret!", CredentialResolverService.ACCEPTED, false, 1)), List.of());
    long id = store.credentials(f, null, 1, 50).getData().get(0).id();

    assertThat(reveal.reveal(f, id)).isEqualTo("s3cret!");

    List<Map<String, Object>> audit = jdbc.queryForList(
        "SELECT action, target_type, target_id, CAST(after_value AS text) AS after FROM audit_log WHERE target_id = ?",
        f + "/" + id);
    assertThat(audit).hasSize(1);
    assertThat(audit.get(0).get("action")).isEqualTo("REVEAL_CREDENTIAL");
    assertThat((String) audit.get(0).get("after")).contains("ftpuser").contains("10.0.0.21:21").doesNotContain("s3cret!");

    UUID other = file();
    assertThatThrownBy(() -> reveal.reveal(other, id)).as("another capture's credential")
        .isInstanceOf(ResourceNotFoundException.class);
  }

  @Test
  void eachKindReplacesOnlyItsOwnSoAFailedPassKeepsTheOther() {
    UUID f = file();
    var hash = new HashResolverService.Hash("NTLM", HashResolverService.NETNTLMV2, 5600, true, "10.0.0.5", 40000,
        "10.0.0.80", 445, "alice", "CORP", "alice::CORP:1122:aabb:0101blob", 7,
        java.time.Instant.parse("2026-01-01T00:00:00Z"), 1);
    store.replaceCleartext(f, List.of(cred("FTP", "ftpuser", "s3cret!", CredentialResolverService.ACCEPTED, false, 1)));
    store.replaceHashes(f, List.of(hash));
    assertThat(store.count(f)).isEqualTo(2);

    // A later analysis whose cleartext pass found nothing but whose hash pass still works: the
    // cleartext login must survive (its pass is kept, not wiped), and the hashes are rewritten.
    store.replaceHashes(f, List.of(hash));
    assertThat(store.count(f)).as("replacing hashes leaves the cleartext login").isEqualTo(2);
    // And rewriting cleartext leaves the hash.
    store.replaceCleartext(f, List.of());
    assertThat(store.count(f)).as("clearing cleartext leaves the hash").isEqualTo(1);
    assertThat(store.credentials(f, null, 1, 50).getData()).singleElement()
        .extracting(CredentialLookup.Credential::secretKind).isEqualTo("hash");
  }

  @Test
  void hashesAreStoredBesideCleartextWithTheirTypeAndRevealGivesTheHashcatLine() {
    UUID f = file();
    var hash = new HashResolverService.Hash("NTLM", HashResolverService.NETNTLMV2, 5600, true, "10.0.0.5", 40000,
        "10.0.0.80", 445, "alice", "CORP", "alice::CORP:1122:aabb:0101blob", 7,
        java.time.Instant.parse("2026-01-01T00:00:00Z"), 1);
    store.replaceForFile(f,
        List.of(cred("FTP", "ftpuser", "s3cret!", CredentialResolverService.ACCEPTED, false, 1)), List.of(hash));
    assertThat(store.count(f)).isEqualTo(2);

    var creds = store.credentials(f, null, 1, 50).getData();
    var hashRow = creds.stream().filter(c -> "hash".equals(c.secretKind())).findFirst().orElseThrow();
    assertThat(hashRow.hashType()).isEqualTo("NetNTLMv2");
    assertThat(hashRow.hashcatMode()).isEqualTo(5600);
    assertThat(hashRow.salted()).isTrue();
    assertThat(hashRow.mechanism()).as("the type shows in the mechanism column").isEqualTo("NetNTLMv2");
    assertThat(hashRow.maskedSecret()).isEqualTo(CredentialLookup.MASK);
    assertThat(creds.get(0).secretKind()).as("the working cleartext login sorts first").isEqualTo("password");

    assertThat(reveal.reveal(f, hashRow.id())).isEqualTo("alice::CORP:1122:aabb:0101blob");
  }

  @Test
  void aSecretWithANulByteIsStoredNotTheWholeBatchLost() {
    UUID f = file();
    store.replaceForFile(f, List.of(
        cred("SMTP", "erin", "a\0b", CredentialResolverService.ACCEPTED, false, 1),
        cred("FTP", "ftpuser", "s3cret!", CredentialResolverService.ACCEPTED, false, 1)), List.of());
    assertThat(store.count(f)).isEqualTo(2);
    long id = store.credentials(f, "erin", 1, 50).getData().get(0).id();
    assertThat(reveal.reveal(f, id)).isEqualTo("a\\0b");
  }

  @Test
  void revealNeedsThePermission() {
    UUID f = file();
    store.replaceForFile(f, List.of(cred("FTP", "ftpuser", "s3cret!", CredentialResolverService.ACCEPTED, false, 1)), List.of());
    long id = store.credentials(f, null, 1, 50).getData().get(0).id();
    List<Map<String, Object>> granted = jdbc.queryForList(
        "SELECT role_key FROM role_permissions WHERE action = 'REVEAL_CREDENTIALS'");
    assertThat(granted).as("V104 grants it to analyst and lead").extracting(r -> r.get("role_key"))
        .containsExactlyInAnyOrder("analyst", "lead");
    jdbc.update("DELETE FROM role_permissions WHERE action = 'REVEAL_CREDENTIALS'");
    try {
      assertThatThrownBy(() -> reveal.reveal(f, id)).isInstanceOf(ForbiddenException.class);
      assertThat(jdbc.queryForObject("SELECT count(*) FROM audit_log WHERE target_id = ?", Long.class, f + "/" + id))
          .as("a refused reveal reveals nothing").isZero();
    } finally {
      jdbc.update("INSERT INTO role_permissions (role_key, action) VALUES ('analyst', 'REVEAL_CREDENTIALS'),"
          + " ('lead', 'REVEAL_CREDENTIALS')");
    }
  }

  /** A login across a network's three weekly captures (#1536): ben's password changed in week 2. */
  @Test
  void acrossANetworksCaptures_aLoginIsOneRow_andRevealListsEachSecretWithItsCapture_audited() {
    UUID w1 = file(), w2 = file(), w3 = file();
    store.replaceForFile(w1, List.of(cred("FTP", "ben", "summer24", CredentialResolverService.ACCEPTED, false, 2)), List.of());
    store.replaceForFile(w2, List.of(cred("FTP", "ben", "winter25", CredentialResolverService.ACCEPTED, false, 1),
        cred("FTP", "admin", "admin", CredentialResolverService.REFUSED, false, 5)), List.of());
    store.replaceForFile(w3, List.of(cred("FTP", "ben", "winter25", CredentialResolverService.ACCEPTED, false, 1)), List.of());
    List<UUID> chain = List.of(w1, w2, w3);

    var page = store.credentialsAcross(chain, null, false, 1, 50);
    assertThat(page.getData()).extracting(c -> c.credential().username())
        .as("working logins first").containsExactly("ben", "admin");
    var ben = page.getData().get(0);
    assertThat(ben.credential().distinctSecrets()).as("the password changed once").isEqualTo(2);
    assertThat(ben.credential().sent()).isEqualTo(4);
    assertThat(ben.credential().outcome()).isEqualTo("ACCEPTED");
    assertThat(ben.spread()).isEqualTo(new com.tracepcap.common.db.CaptureSpread(0, 2, 3));
    assertThat(page.getData().get(1).credential().outcome()).isEqualTo("REFUSED");
    assertThat(store.credentialsAcross(chain, "winter", false, 1, 50).getTotal())
        .as("the search never matches a secret").isZero();
    assertThat(store.countsAcross(chain)).isEqualTo(new CredentialLookup.NetworkCounts(2, 0));
    assertThat(store.credentialsAcross(chain.subList(0, 2), null, true, 1, 50).getData())
        .extracting(c -> c.credential().username()).containsExactly("admin");

    // The network's reveal: through each capture's own reveal, one audit entry per credential read.
    UUID net = UUID.randomUUID();
    jdbc.update("INSERT INTO networks (id, name) VALUES (?, ?)", net, "creds-" + net);
    for (int i = 0; i < 3; i++) {
      jdbc.update("INSERT INTO network_snapshots (id, network_id, file_id, snapshot_order) VALUES (?, ?, ?, ?)",
          UUID.randomUUID(), net, chain.get(i), i);
    }
    var key = new com.tracepcap.monitor.dto.NetworkArtifactDtos.RevealLoginRequest("FTP", "10.0.0.21", 21, "ben", "password");
    var revealed = networkArtifacts.reveal(net, key);
    assertThat(revealed.secrets()).extracting(r -> r.snapshot().order() + ":" + r.secret())
        .containsExactly("0:summer24", "1:winter25", "2:winter25");
    Long audited = jdbc.queryForObject(
        "SELECT count(*) FROM audit_log WHERE action = 'REVEAL_CREDENTIAL' AND (target_id LIKE ? OR target_id LIKE ? OR target_id LIKE ?)",
        Long.class, w1 + "/%", w2 + "/%", w3 + "/%");
    assertThat(audited).as("one entry per credential read, in its capture").isEqualTo(3);

    jdbc.update("DELETE FROM role_permissions WHERE action = 'REVEAL_CREDENTIALS'");
    try {
      assertThatThrownBy(() -> networkArtifacts.reveal(net, key)).isInstanceOf(ForbiddenException.class);
      assertThat(jdbc.queryForObject(
          "SELECT count(*) FROM audit_log WHERE action = 'REVEAL_CREDENTIAL' AND target_id LIKE ?", Long.class, w1 + "/%"))
          .as("a refused reveal reveals and records nothing more").isEqualTo(1);
    } finally {
      jdbc.update("INSERT INTO role_permissions (role_key, action) VALUES ('analyst', 'REVEAL_CREDENTIALS'),"
          + " ('lead', 'REVEAL_CREDENTIALS')");
    }
    assertThatThrownBy(() -> networkArtifacts.reveal(net,
        new com.tracepcap.monitor.dto.NetworkArtifactDtos.RevealLoginRequest("FTP", "10.0.0.21", 21, "nobody", "password")))
        .isInstanceOf(ResourceNotFoundException.class);
  }
}
