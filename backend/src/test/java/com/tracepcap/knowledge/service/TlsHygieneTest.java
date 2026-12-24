package com.tracepcap.knowledge.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.analysis.spi.ConversationLookup.CertFacts;
import com.tracepcap.analysis.spi.ConversationLookup.ConversationFacts;
import com.tracepcap.analysis.spi.ConversationLookup.Findings;
import com.tracepcap.analysis.spi.ConversationLookup.FlowIdentity;
import com.tracepcap.analysis.spi.ConversationLookup.TlsFacts;
import com.tracepcap.knowledge.service.TlsHygiene.Kind;
import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** A conversation's TLS problems, at the capture's own time (#1486). */
class TlsHygieneTest {

  private static final LocalDateTime AT = LocalDateTime.of(2020, 7, 7, 9, 0);

  private static ConversationFacts conv(TlsFacts tls, String... risks) {
    var flow = new FlowIdentity("10.0.0.5", 50000, "203.0.113.9", 443, "10.0.0.5", 50000, "TCP", 10, 5000, AT, AT.plusSeconds(5));
    var findings = new Findings("TLS", null, "Web", List.of(risks), List.of(), List.of(), List.of());
    return new ConversationFacts(UUID.randomUUID(), UUID.randomUUID(), flow, tls, findings);
  }

  private static TlsFacts tls(LocalDateTime notBefore, LocalDateTime notAfter, String version, CertFacts cert, String sni) {
    return new TlsFacts(sni, "CN=Issuer", "CN=Subject", notBefore, notAfter, null, null, null, version, cert);
  }

  private static List<Kind> kinds(ConversationFacts c) {
    return TlsHygiene.problems(c).stream().map(TlsHygiene.TlsProblem::kind).toList();
  }

  @Test
  void aCertificateValidWhenTheTrafficWasRecordedIsntExpired_evenIfItIsNow() {
    var valid = conv(tls(AT.minusYears(1), AT.plusMonths(3), "TLS 1.2", null, null));
    assertThat(kinds(valid)).isEmpty();
    var expired = conv(tls(AT.minusYears(2), AT.minusDays(1), "TLS 1.2", null, null));
    assertThat(kinds(expired)).containsExactly(Kind.EXPIRED);
    var early = conv(tls(AT.plusDays(2), AT.plusYears(1), "TLS 1.2", null, null));
    assertThat(kinds(early)).containsExactly(Kind.NOT_YET_VALID);
  }

  @Test
  void oldProtocols_weakKeysAndSignatures_aMismatchedName_andSelfSigned() {
    var cert = new CertFacts(List.of("other.example"), "RSA", 1024, "SHA1withRSA", true, 1);
    var c = conv(tls(AT.minusYears(1), AT.plusYears(1), "TLS 1.0", cert, "bank.example"));
    assertThat(kinds(c)).containsExactlyInAnyOrder(
        Kind.NAME_MISMATCH, Kind.SELF_SIGNED, Kind.OLD_PROTOCOL, Kind.WEAK_KEY, Kind.WEAK_SIGNATURE);
    assertThat(kinds(conv(tls(null, null, "SSLv3", null, null)))).containsExactly(Kind.OLD_PROTOCOL);
    assertThat(kinds(conv(tls(null, null, "TLS 1.3", null, null)))).isEmpty();
  }

  @Test
  void nDpiSaysWhatIsntStored_theCipherSuite() {
    assertThat(kinds(conv(tls(null, null, null, null, null), "weak_tls_cipher", "obsolete_tls_version")))
        .containsExactly(Kind.OLD_PROTOCOL, Kind.WEAK_CIPHER);
  }

  @Test
  void theServerIsTheSideThatDidntOpenTheConversation() {
    var c = conv(tls(null, null, "TLS 1.0", null, null));
    assertThat(TlsHygieneService.serverOf(c)).isEqualTo("203.0.113.9");
  }

  /** No time for the traffic: no date is judged, rather than today's. */
  @Test
  void withoutTheTrafficsTimeNoDateIsJudged() {
    var flow = new FlowIdentity("10.0.0.5", 50000, "203.0.113.9", 443, "10.0.0.5", 50000, "TCP", 10, 5000, null, null);
    var c = new ConversationFacts(UUID.randomUUID(), UUID.randomUUID(), flow,
        tls(LocalDateTime.of(2030, 1, 1, 0, 0), LocalDateTime.of(2001, 1, 1, 0, 0), "TLS 1.2", null, null),
        new Findings("TLS", null, "Web", List.of(), List.of(), List.of(), List.of()));
    assertThat(kinds(c)).isEmpty();
    assertThat(TlsHygiene.expired(c)).isFalse();
  }

  /** The panel takes nDPI's word when no certificate was kept; the story's predicate doesn't. */
  @Test
  void nDpisSelfSignedCountsOnTheCardOnly() {
    var c = conv(new TlsFacts(null, "CN=A", "CN=B", null, null, "ja3", null, null, "TLS 1.2", null), "self_signed_certificate");
    assertThat(kinds(c)).containsExactly(Kind.SELF_SIGNED);
    assertThat(TlsHygiene.selfSigned(c)).isFalse();
  }

  /** Loopback: both sides one address, so the server is found by the initiator's port. */
  @Test
  void onLoopbackTheServerIsFoundByPort() {
    var flow = new FlowIdentity("127.0.0.1", 443, "127.0.0.1", 50000, "127.0.0.1", 50000, "TCP", 10, 5000, AT, AT);
    var c = new ConversationFacts(UUID.randomUUID(), UUID.randomUUID(), flow,
        tls(null, null, "TLS 1.0", null, null), new Findings("TLS", null, "Web", List.of(), List.of(), List.of(), List.of()));
    assertThat(TlsHygieneService.serverIsSource(c)).isTrue();
  }
}
