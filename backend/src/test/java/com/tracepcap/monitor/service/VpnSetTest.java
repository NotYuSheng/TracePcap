package com.tracepcap.monitor.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.analysis.spi.ConversationLookup.ConversationFacts;
import com.tracepcap.analysis.spi.ConversationLookup.Findings;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** Which VPNs a capture shows, for VPN_DRIFT (#294). */
class VpnSetTest {

  private static ConversationFacts conv(String app, String category, List<String> risks) {
    return new ConversationFacts(UUID.randomUUID(), UUID.randomUUID(), null, null,
        new Findings(app, null, category, risks, List.of(), List.of(), List.of()));
  }

  @Test
  void aVpnApplication_counts_byName_andARiskNamingAVpnStillDoes() {
    assertThat(ChangeDetectionService.vpnSet(List.of(
            conv("WireGuard", "VPN", List.of()),
            conv("OpenVPN", " vpn ", null),
            conv("HTTP", "Web", List.of("Known Proto on Non Std Port")),
            conv(null, "VPN", List.of()),
            conv("TLS", "Web", List.of("Obfuscated VPN traffic")))))
        .containsExactly("Obfuscated VPN traffic", "OpenVPN", "VPN", "WireGuard");
  }

  @Test
  void noVpn_isAnEmptySet() {
    assertThat(ChangeDetectionService.vpnSet(List.of(conv("DNS", "Network", List.of())))).isEmpty();
  }
}
