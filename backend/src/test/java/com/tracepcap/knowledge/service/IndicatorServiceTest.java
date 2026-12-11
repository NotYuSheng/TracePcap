package com.tracepcap.knowledge.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.common.attack.AttackTag;
import com.tracepcap.knowledge.service.IndicatorService.Type;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;

/** The pieces of a capture's indicators (#1489). */
class IndicatorServiceTest {

  private static final com.tracepcap.common.net.LocalityRules RULES =
      com.tracepcap.common.net.LocalityRules.RFC_ONLY;

  @Test
  void aRequestLineGivesItsUrl_andTheUrlItsHost() {
    assertThat(IndicatorService.urlOf("POST http://194.180.191.64/fakeurl.htm (65×)")).isEqualTo("http://194.180.191.64/fakeurl.htm");
    assertThat(IndicatorService.urlOf("GET http://evil.example/a")).isEqualTo("http://evil.example/a");
    assertThat(IndicatorService.urlOf("not a request at all")).isNull();
    assertThat(IndicatorService.hostOf("http://Evil.Example:8080/a")).isEqualTo("evil.example");
    assertThat(IndicatorService.hostOf("http://[fd00::1]/a")).isEqualTo("fd00::1");
    assertThat(IndicatorService.hostOf("http://evil.example/My Invoice.exe")).isEqualTo("evil.example");
    assertThat(IndicatorService.hostOf("http://bad_host.example:8080/x")).isEqualTo("bad_host.example");
  }

  @Test
  void anAnswersTechniquesAreTheOnesItsCheckTagged() {
    var tags = List.of(
        AttackTag.technique("TA0011", "T1219", "Remote Access Software", AttackTag.Source.CHECK, "remote-access: NetSupport"),
        AttackTag.technique("TA0011", "T1105", "Ingress Tool Transfer", AttackTag.Source.CHECK, "downloads"),
        AttackTag.technique("TA0011", "T1071", "Application Layer Protocol", AttackTag.Source.RULE, "remote-access"));
    assertThat(IndicatorService.techniquesOf("remote-access", tags)).containsExactly("T1219");
    assertThat(IndicatorService.techniquesOf("downloads", tags)).containsExactly("T1105");
  }

  @Test
  void oneIndicatorFromSeveralAnswersTakesTheHighestConfidenceAndTheWidestSpan() {
    var b = new IndicatorService.Builder(RULES);
    b.address("93.152.209.36", 60, "remote-access server", Instant.parse("2026-11-10T09:05:00Z"), null, List.of(), List.of("T1219"));
    b.address("93.152.209.36", 90, "C2, from an IDS rule", Instant.parse("2026-11-10T09:00:00Z"),
        Instant.parse("2026-11-10T10:00:00Z"), List.of("NetSupport RAT"), List.of("T1571"));
    b.address("Evil.Example", 40, "suspected C2", null, null, List.of(), List.of());
    var out = b.result();
    assertThat(out).hasSize(2);
    var ip = out.stream().filter(i -> i.type() == Type.IPV4_ADDR).findFirst().orElseThrow();
    assertThat(ip.confidence()).isEqualTo(90);
    assertThat(ip.sources()).containsExactly("remote-access server", "C2, from an IDS rule");
    assertThat(ip.firstSeen()).isEqualTo(Instant.parse("2026-11-10T09:00:00Z"));
    assertThat(ip.lastSeen()).isEqualTo(Instant.parse("2026-11-10T10:00:00Z"));
    assertThat(ip.techniques()).containsExactly("T1219", "T1571");
    assertThat(out).anySatisfy(i -> {
      assertThat(i.type()).isEqualTo(Type.DOMAIN_NAME);
      assertThat(i.value()).isEqualTo("evil.example");
    });
  }

  /** A block list must never take an address or name inside the network. */
  @Test
  void nothingInsideTheNetworkBecomesAnIndicator() {
    var b = new IndicatorService.Builder(RULES);
    b.address("10.0.0.5", 90, "C2", null, null, List.of(), List.of());
    b.add(Type.URL, "http://localhost/x.js", 50, "download", null, null, List.of(), List.of());
    b.add(Type.URL, "http://127.0.0.1/x.js", 50, "download", null, null, List.of(), List.of());
    b.add(Type.DOMAIN_NAME, "printer.local", 50, "server name", null, null, List.of(), List.of());
    b.add(Type.URL, "http://evil.example/x.js", 50, "download", null, null, List.of(), List.of());
    b.add(Type.JA3, "e7d705a3286e19ea42f587b344ee6865", 70, "client", null, null, List.of(), List.of());
    assertThat(b.result()).extracting(IndicatorService.Indicator::value)
        .containsExactlyInAnyOrder("http://evil.example/x.js", "e7d705a3286e19ea42f587b344ee6865");
  }
}
