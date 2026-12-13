package com.tracepcap.monitor.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.analysis.spi.HostClassificationLookup.HostFacts;
import com.tracepcap.analysis.spi.OsFingerprintLookup.OsGuess;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** A device whose TCP handshakes fingerprint as another OS family between snapshots (#1487). */
class OsChangeDetectionTest {

  private static HostFacts host(String ip, String mac) {
    return new HostFacts(ip, mac, null, null, null, null, null, null, 0, null, null, 0, List.of());
  }

  private static OsGuess os(String ip, String name, String flavor, int confidence, boolean fuzzy) {
    return new OsGuess(ip, "REQUEST", name, flavor, "x", false, "tracepcap", confidence, fuzzy, "", "", 5);
  }

  @Test
  void aSameMacFromWindowsToLinuxIsAChange_evenOnANewAddress() {
    var changes = ChangeDetectionService.osChanges(
        Map.of("aa:bb", host("10.0.0.5", "aa:bb")), Map.of("aa:bb", host("10.0.0.9", "aa:bb")),
        List.of(os("10.0.0.5", "Windows", "10 or 11", 80, false)), List.of(os("10.0.0.9", "Linux", "4.x-6.x", 80, false)));
    assertThat(changes).singleElement().satisfies(c -> {
      assertThat(c.mac()).isEqualTo("aa:bb");
      assertThat(c.from()).isEqualTo("Windows 10 or 11");
      assertThat(c.to()).isEqualTo("Linux 4.x-6.x");
      assertThat(c.toIp()).isEqualTo("10.0.0.9");
    });
  }

  @Test
  void anotherVersion_aFuzzyGuess_orALowConfidenceOneIsNoChange() {
    var hosts = Map.of("aa:bb", host("10.0.0.5", "aa:bb"));
    assertThat(ChangeDetectionService.osChanges(hosts, hosts,
        List.of(os("10.0.0.5", "Windows", "7 or 8", 65, false)), List.of(os("10.0.0.5", "Windows", "10 or 11", 80, false)))).isEmpty();
    assertThat(ChangeDetectionService.osChanges(hosts, hosts,
        List.of(os("10.0.0.5", "Windows", "XP", 65, false)), List.of(os("10.0.0.5", "Linux", "2.6.x", 45, true)))).isEmpty();
    assertThat(ChangeDetectionService.osChanges(hosts, hosts,
        List.of(os("10.0.0.5", "Windows", "XP", 65, false)), List.of(os("10.0.0.5", "Linux", "2.2.x-3.x", 45, false)))).isEmpty();
  }
}
