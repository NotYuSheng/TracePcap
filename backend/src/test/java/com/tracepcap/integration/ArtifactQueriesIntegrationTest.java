package com.tracepcap.integration;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.analysis.spi.ConversationArtifactLookup;
import com.tracepcap.common.dto.PagedResponse;
import com.tracepcap.hostlog.service.HostLogArtifacts;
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

/** The Artifacts page's capture-wide sections, aggregated in SQL (#1528). */
@SpringBootTest
@Testcontainers
class ArtifactQueriesIntegrationTest {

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
  @Autowired private ConversationArtifactLookup conversations;
  @Autowired private HostLogArtifacts hostLogs;
  @Autowired private com.tracepcap.extraction.service.ExtractedFileArtifacts fileArtifacts;

  private UUID file() {
    UUID file = UUID.randomUUID();
    jdbc.update(
        "INSERT INTO files (id, file_name, file_size, minio_path, uploaded_at, status) VALUES (?, ?, 1, ?, ?, 'COMPLETED')",
        file, "f.pcap", "f.pcap", LocalDateTime.now());
    return file;
  }

  /** A conversation the client opened, unless {@code reversed}: then the server's side is the source. */
  private void conv(UUID file, String client, String server, boolean reversed, String host, String tlsVersion,
      String subject, String issuer, String[] sans, String[] agents) {
    String src = reversed ? server : client, dst = reversed ? client : server;
    jdbc.update(
        "INSERT INTO conversations (id, file_id, src_ip, src_port, dst_ip, dst_port, protocol, initiator_ip,"
            + " start_time, end_time, packet_count, total_bytes, hostname, tls_version, tls_subject, tls_issuer,"
            + " tls_sans, tls_self_signed, http_user_agents)"
            + " VALUES (?, ?, ?, 1000, ?, 443, 'TCP', ?, ?, ?, 2, 100, ?, ?, ?, ?, ?, ?, ?)",
        UUID.randomUUID(), file, src, dst, client, LocalDateTime.of(2026, 1, 1, 0, 0),
        LocalDateTime.of(2026, 1, 1, 0, 1), host, tlsVersion, subject, issuer, sans,
        subject != null && subject.equals(issuer), agents);
  }

  @Test
  void websitesCertificatesAndUserAgentsAreCountedAcrossTheCapture() {
    UUID f = file();
    conv(f, "10.0.0.5", "93.184.216.34", false, "Example.com", "TLSv1.3", "CN=example.com", "CN=Acme CA",
        new String[] {"example.com", "www.example.com"}, null);
    conv(f, "10.0.0.6", "93.184.216.34", true, "example.com", "TLSv1.3", "CN=example.com", "CN=Acme CA",
        new String[] {"example.com", "www.example.com"}, null);
    conv(f, "10.0.0.5", "198.51.100.7", false, "plain.test", null, "CN=self", "CN=self", null,
        new String[] {"curl/8.0", "Mozilla/5.0"});
    conv(f, "10.0.0.7", "198.51.100.7", false, null, null, null, null, null, new String[] {"curl/8.0", "curl/8.0"});
    conv(file(), "10.9.9.9", "203.0.113.1", false, "other-capture.test", null, null, null, null, null);

    PagedResponse<ConversationArtifactLookup.Website> sites = conversations.websites(f, null, 1, 50);
    assertThat(sites.getTotal()).isEqualTo(2);
    ConversationArtifactLookup.Website top = sites.getData().get(0);
    assertThat(top.name()).isEqualTo("example.com");
    assertThat(top.conversations()).isEqualTo(2);
    assertThat(top.clientCount()).as("the reversed row's client is its destination").isEqualTo(2);
    assertThat(top.servers()).containsExactly("93.184.216.34");
    assertThat(top.serverCount()).isEqualTo(1);
    assertThat(top.encrypted()).isTrue();
    assertThat(sites.getData().get(1).encrypted()).isFalse();
    assertThat(conversations.websites(f, "PLAIN", 1, 50).getData())
        .extracting(ConversationArtifactLookup.Website::name).containsExactly("plain.test");

    PagedResponse<ConversationArtifactLookup.Certificate> certs = conversations.certificates(f, null, 1, 50);
    assertThat(certs.getTotal()).isEqualTo(2);
    assertThat(certs.getData().get(0).sans()).containsExactly("example.com", "www.example.com");
    assertThat(certs.getData().get(0).servers()).containsExactly("93.184.216.34");
    assertThat(certs.getData().get(1).selfSigned()).isTrue();
    assertThat(conversations.certificates(f, "www.example", 1, 50).getTotal()).as("search covers SANs").isEqualTo(1);

    PagedResponse<ConversationArtifactLookup.UserAgent> agents = conversations.userAgents(f, null, 1, 50);
    assertThat(agents.getData()).extracting(ConversationArtifactLookup.UserAgent::userAgent)
        .containsExactly("curl/8.0", "Mozilla/5.0");
    assertThat(agents.getData().get(0).clientCount()).isEqualTo(2);
    assertThat(agents.getData().get(0).conversations())
        .as("a conversation repeating its agent counts once").isEqualTo(2);

    assertThat(conversations.counts(f)).isEqualTo(new ConversationArtifactLookup.Counts(2, 2, 2));
    assertThat(conversations.websites(f, null, 2, 1).getData()).extracting(ConversationArtifactLookup.Website::name)
        .containsExactly("plain.test");

    PagedResponse<ConversationArtifactLookup.Website> pastTheEnd = conversations.websites(f, null, 5, 1);
    assertThat(pastTheEnd.getData()).isEmpty();
    assertThat(pastTheEnd.getTotal()).as("a page past the end still says how many there are").isEqualTo(2);
    assertThat(pastTheEnd.getTotalPages()).isEqualTo(2);
  }

  @Test
  void acrossANetworksSnapshots_eachArtifactSaysWhereItWasSeen_andWhatIsNew() {
    // Three weekly captures of one network, oldest first.
    UUID w1 = file(), w2 = file(), w3 = file();
    conv(w1, "10.0.0.5", "93.184.216.34", false, "example.com", "TLSv1.3", "CN=example.com", "CN=Acme CA", null,
        new String[] {"curl/8.0"});
    conv(w2, "10.0.0.5", "93.184.216.34", false, "example.com", "TLSv1.3", "CN=example.com", "CN=Acme CA", null, null);
    conv(w2, "10.0.0.6", "198.51.100.7", false, "only-week2.test", null, null, null, null, null);
    conv(w3, "10.0.0.5", "93.184.216.34", true, "Example.com", "TLSv1.3", "CN=example.com", "CN=Acme CA", null, null);
    conv(w3, "10.0.0.8", "203.0.113.9", false, "new-in-week3.test", "TLSv1.2", "CN=new", "CN=new", null,
        new String[] {"python-requests/2.31"});
    conv(file(), "10.9.9.9", "203.0.113.1", false, "not-this-network.test", null, null, null, null, null);
    List<UUID> chain = List.of(w1, w2, w3);

    var sites = conversations.websitesAcross(chain, null, false, 1, 50);
    assertThat(sites.getTotal()).isEqualTo(3);
    assertThat(sites.getData()).extracting(w -> w.website().name())
        .as("newest first").containsExactly("new-in-week3.test", "only-week2.test", "example.com");
    var example = sites.getData().get(2);
    assertThat(example.spread()).isEqualTo(new com.tracepcap.common.db.CaptureSpread(0, 2, 3));
    assertThat(example.website().conversations()).isEqualTo(3);
    assertThat(sites.getData().get(1).spread()).isEqualTo(new com.tracepcap.common.db.CaptureSpread(1, 1, 1));

    var fresh = conversations.websitesAcross(chain, null, true, 1, 50);
    assertThat(fresh.getData()).extracting(w -> w.website().name()).containsExactly("new-in-week3.test");
    assertThat(fresh.getTotal()).isEqualTo(1);
    assertThat(conversations.websitesAcross(chain, "EXAMPLE", false, 1, 50).getData())
        .extracting(w -> w.website().name()).containsExactly("example.com");

    var certs = conversations.certificatesAcross(chain, null, false, 1, 50);
    assertThat(certs.getData()).extracting(c -> c.certificate().subject()).containsExactly("CN=new", "CN=example.com");
    assertThat(certs.getData().get(1).spread()).isEqualTo(new com.tracepcap.common.db.CaptureSpread(0, 2, 3));
    assertThat(conversations.certificatesAcross(chain, null, true, 1, 50).getTotal()).isEqualTo(1);

    var agents = conversations.userAgentsAcross(chain, null, false, 1, 50);
    assertThat(agents.getData()).extracting(a -> a.userAgent().userAgent())
        .containsExactly("python-requests/2.31", "curl/8.0");
    assertThat(agents.getData().get(1).spread()).isEqualTo(new com.tracepcap.common.db.CaptureSpread(0, 0, 1));

    assertThat(conversations.countsAcross(chain))
        .isEqualTo(new ConversationArtifactLookup.NetworkCounts(3, 1, 2, 1, 2, 1));

    var pastTheEnd = conversations.websitesAcross(chain, null, true, 4, 1);
    assertThat(pastTheEnd.getData()).isEmpty();
    assertThat(pastTheEnd.getTotal()).as("the count query binds the same parameters").isEqualTo(1);

    assertThat(conversations.websitesAcross(List.of(), null, false, 1, 50).getTotal()).isZero();
    assertThat(conversations.countsAcross(List.of()))
        .isEqualTo(new ConversationArtifactLookup.NetworkCounts(0, 0, 0, 0, 0, 0));
  }

  @Test
  void dnsNamesAcrossANetworksSnapshots_sayWhereTheyWereSeen() {
    UUID w1 = file(), w2 = file(), w3 = file();
    String insert = "INSERT INTO dns_query_log (file_id, server_ip, query_name, query_type, response_code,"
        + " resolved_ips, query_count, resolvable) VALUES (?, '10.0.0.53', ?, 'A', ?, ?, ?, ?)";
    jdbc.update(insert, w1, "Example.com", "NOERROR", "93.184.216.34", 3, true);
    jdbc.update(insert, w2, "example.com", "NOERROR", "93.184.216.34", 2, true);
    jdbc.update(insert, w2, "week2.test", "NOERROR", "198.51.100.7", 1, true);
    jdbc.update(insert, w3, "example.com", "NOERROR", "93.184.216.34", 1, true);
    jdbc.update(insert, w3, "xk3j9qpz.bad", "NXDOMAIN", null, 4, false);
    jdbc.update(insert, file(), "other-network.test", "NOERROR", "203.0.113.1", 1, true);
    List<UUID> chain = List.of(w1, w2, w3);

    var names = hostLogs.dnsNamesAcross(chain, null, false, 1, 50);
    assertThat(names.getData()).extracting(n -> n.dnsName().name())
        .as("newest first").containsExactly("xk3j9qpz.bad", "week2.test", "example.com");
    var example = names.getData().get(2);
    assertThat(example.spread()).isEqualTo(new com.tracepcap.common.db.CaptureSpread(0, 2, 3));
    assertThat(example.dnsName().lookups()).as("lookups add up across captures").isEqualTo(6);

    var fresh = hostLogs.dnsNamesAcross(chain, null, true, 1, 50);
    assertThat(fresh.getData()).singleElement().satisfies(n -> {
      assertThat(n.dnsName().name()).isEqualTo("xk3j9qpz.bad");
      assertThat(n.dnsName().answered()).isFalse();
      assertThat(n.dnsName().responseCodes()).containsExactly("NXDOMAIN");
    });
    assertThat(hostLogs.dnsNamesAcross(chain, "WEEK2", false, 1, 50).getTotal()).isEqualTo(1);
    assertThat(hostLogs.countsAcross(chain)).isEqualTo(new HostLogArtifacts.NetworkCounts(3, 1, 0, 0));
    assertThat(hostLogs.dnsNamesAcross(chain, null, true, 3, 1).getTotal())
        .as("a page past the end binds the same parameters").isEqualTo(1);
    assertThat(hostLogs.countsAcross(List.of())).isEqualTo(new HostLogArtifacts.NetworkCounts(0, 0, 0, 0));
  }

  @Test
  void webRequestsAndFilesAcrossANetworksSnapshots() {
    UUID w1 = file(), w2 = file(), w3 = file();
    String web = "INSERT INTO http_endpoint_log (file_id, server_ip, method, path, request_count, success_count,"
        + " client_error_count, server_error_count, top_status) VALUES (?, '10.0.0.80', ?, ?, ?, ?, ?, 0, ?)";
    jdbc.update(web, w1, "GET", "/index.html", 4, 4, 0, 200);
    jdbc.update(web, w3, "GET", "/index.html", 6, 5, 1, 200);
    jdbc.update(web, w3, "POST", "/admin/login", 9, 0, 9, 401);
    String f = "INSERT INTO extracted_files (id, file_id, filename, mime_type, file_size, sha256, minio_path,"
        + " extraction_method, skipped_reason, scan_verdict, scan_detail, source_url, created_at)"
        + " VALUES (?, ?, ?, ?, ?, ?, ?, 'tshark_http', ?, ?, ?, ?, now())";
    jdbc.update(f, UUID.randomUUID(), w1, "setup.exe", "application/x-msdownload", 100L, "AA11", "p1", null, null, null, "http://x/setup.exe");
    jdbc.update(f, UUID.randomUUID(), w2, "setup(1).exe", "application/x-msdownload", 100L, "aa11", "p2", null, null, null, null);
    jdbc.update(f, UUID.randomUUID(), w3, "invoice.exe", "application/x-msdownload", 50L, "bb22", "p3", null, "malicious", "ClamAV: Win.Trojan.X", null);
    jdbc.update(f, UUID.randomUUID(), w3, "huge.iso", null, 9_000_000_000L, null, null, "exceeds_size_limit", null, null, null);
    List<UUID> chain = List.of(w1, w2, w3);

    var reqs = hostLogs.webRequestsAcross(chain, null, false, 1, 50);
    assertThat(reqs.getData()).extracting(r -> r.webRequest().path()).containsExactly("/admin/login", "/index.html");
    var index = reqs.getData().get(1);
    assertThat(index.webRequest().requests()).isEqualTo(10);
    assertThat(index.webRequest().clientErrors()).isEqualTo(1);
    assertThat(index.spread()).isEqualTo(new com.tracepcap.common.db.CaptureSpread(0, 2, 2));
    assertThat(hostLogs.webRequestsAcross(chain, null, true, 1, 50).getData())
        .extracting(r -> r.webRequest().path()).containsExactly("/admin/login");
    assertThat(hostLogs.countsAcross(chain)).isEqualTo(new HostLogArtifacts.NetworkCounts(0, 0, 2, 1));

    var files = fileArtifacts.filesAcross(chain, null, false, 1, 50);
    assertThat(files.getData()).extracting(x -> x.file().sha256())
        .as("malicious first; the size-limit skip has no hash").containsExactly("bb22", "aa11");
    var bad = files.getData().get(0).file();
    assertThat(bad.malicious()).isTrue();
    assertThat(bad.scanDetail()).isEqualTo("ClamAV: Win.Trojan.X");
    var setup = files.getData().get(1);
    assertThat(setup.file().copies()).as("hashes match whatever their case").isEqualTo(2);
    assertThat(setup.file().names()).containsExactlyInAnyOrder("setup.exe", "setup(1).exe");
    assertThat(setup.file().sourceUrl()).isEqualTo("http://x/setup.exe");
    assertThat(setup.spread()).isEqualTo(new com.tracepcap.common.db.CaptureSpread(0, 1, 2));
    assertThat(fileArtifacts.filesAcross(chain, "invoice", false, 1, 50).getTotal()).isEqualTo(1);
    assertThat(fileArtifacts.countsAcross(chain))
        .isEqualTo(new com.tracepcap.extraction.service.ExtractedFileArtifacts.NetworkCounts(2, 1, 1));
  }

  @Test
  void dnsNamesMergeAcrossServersAndWebRequestsAreListed() {
    UUID f = file();
    jdbc.update("INSERT INTO dns_query_log (file_id, server_ip, query_name, query_type, response_code, resolved_ips,"
        + " query_count, resolvable) VALUES (?, '10.0.0.53', 'Example.com', 'A', 'NOERROR', '93.184.216.34', 3, true),"
        + " (?, '10.0.0.54', 'example.com', 'AAAA', 'NOERROR', '2606:2800:220:1::1', 2, true),"
        + " (?, '10.0.0.53', 'nx.bad', 'A', 'NXDOMAIN', NULL, 1, false)", f, f, f);
    jdbc.update("INSERT INTO http_endpoint_log (file_id, server_ip, method, path, request_count, success_count,"
        + " top_status) VALUES (?, '10.0.0.80', 'GET', '/index.html', 4, 4, 200), (?, '10.0.0.80', 'POST', '/login', 1, 0, 401)",
        f, f);

    PagedResponse<HostLogArtifacts.DnsName> names = hostLogs.dnsNames(f, null, 1, 50);
    assertThat(names.getTotal()).isEqualTo(2);
    HostLogArtifacts.DnsName top = names.getData().get(0);
    assertThat(top.name()).isEqualTo("example.com");
    assertThat(top.lookups()).isEqualTo(5);
    assertThat(top.types()).containsExactlyInAnyOrder("A", "AAAA");
    assertThat(top.resolvedTo()).containsExactlyInAnyOrder("93.184.216.34", "2606:2800:220:1::1");
    assertThat(top.servers()).containsExactlyInAnyOrder("10.0.0.53", "10.0.0.54");
    assertThat(top.serverCount()).isEqualTo(2);
    assertThat(names.getData().get(1).answered()).isFalse();

    assertThat(hostLogs.webRequests(f, "login", 1, 50).getData())
        .extracting(HostLogArtifacts.WebRequest::path).containsExactly("/login");
    assertThat(hostLogs.webRequests(f, "login", 9, 50).getTotal()).isEqualTo(1);
    assertThat(hostLogs.counts(f)).isEqualTo(new HostLogArtifacts.Counts(2, 2));
  }
}
