package com.tracepcap.knowledge.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.knowledge.service.IndicatorService.Indicator;
import com.tracepcap.knowledge.service.IndicatorService.Type;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** Zeek Intel and block lists from a capture's indicators (#1698). */
class SensorExportsTest {

  private static Indicator ind(Type t, String v, int confidence, String source) {
    return new Indicator(t, v, confidence, List.of(source), null, null, List.of("NetSupport"), List.of());
  }

  private static final List<Indicator> ALL = List.of(
      ind(Type.IPV4_ADDR, "93.152.209.36", 90, "C2, measured"),
      ind(Type.IPV6_ADDR, "2001:db8::66", 40, "C2, suspected"),
      ind(Type.DOMAIN_NAME, "evil.example", 80, "host of a C2 URL"),
      ind(Type.DOMAIN_NAME, "cdn.example", 40, "server name in C2 traffic"),
      ind(Type.URL, "http://evil.example/gate\tphp", 80, "URL an IDS alert fired on"),
      ind(Type.FILE_SHA256, "ab".repeat(32), 60, "downloaded file"),
      ind(Type.JA3, "e7d705a3286e19ea42f587b344ee6865", 90, "JA3"));

  @Test
  void zeekIntel_holdsTheMaliciousOnes_inZeeksOwnTypes() {
    String intel = IndicatorFormats.zeekIntel(UUID.randomUUID(), "case.pcap", ALL);
    List<String> lines = intel.lines().toList();
    assertThat(lines.get(0)).isEqualTo("#fields\tindicator\tindicator_type\tmeta.source\tmeta.desc\tmeta.url");
    assertThat(lines).hasSize(5);
    assertThat(lines.subList(1, lines.size())).allSatisfy(l -> assertThat(l.split("\t", -1)).hasSize(5));
    assertThat(intel)
        .contains("93.152.209.36\tIntel::ADDR\tTracePcap: case.pcap\tconfidence 90; NetSupport; C2, measured\t-")
        .contains("evil.example\tIntel::DOMAIN")
        .contains("evil.example/gate php\tIntel::URL")
        .contains("ab".repeat(32) + "\tIntel::FILE_HASH")
        .doesNotContain("2001:db8::66").doesNotContain("cdn.example").doesNotContain("e7d705");
  }

  @Test
  void blockLists_areOneMaliciousValuePerLine() {
    assertThat(IndicatorFormats.blockList(ALL, IndicatorFormats.BlockListKind.ADDRESSES)).isEqualTo("93.152.209.36\n");
    assertThat(IndicatorFormats.blockList(ALL, IndicatorFormats.BlockListKind.DOMAINS)).isEqualTo("evil.example\n");
    assertThat(IndicatorFormats.blockList(List.of(), IndicatorFormats.BlockListKind.DOMAINS)).isEmpty();
  }
}
