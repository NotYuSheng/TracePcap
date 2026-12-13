package com.tracepcap.monitor.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.analysis.spi.HostClassificationLookup.HostFacts;
import com.tracepcap.analysis.spi.OsFingerprintLookup.OsGuess;
import com.tracepcap.common.net.LocalityRules;
import java.util.List;
import org.junit.jupiter.api.Test;

/** A device whose TCP handshakes fingerprint as another OS family between snapshots (#1487). */
class OsChangeDetectionTest {

  private static final LocalityRules RULES = LocalityRules.RFC_ONLY;

  private static HostFacts host(String ip, String mac) {
    return new HostFacts(ip, mac, null, null, null, null, null, null, 0, null, null, 0, List.of());
  }

  private static OsGuess os(String ip, String name, String flavor, String osClass, int confidence, boolean fuzzy) {
    return new OsGuess(ip, "REQUEST", name, flavor, osClass, false, "tracepcap", confidence, fuzzy, "", "", 5);
  }

  @Test
  void aSameMacFromWindowsToLinuxIsAChange_evenOnANewAddress_andInAnotherCase() {
    var changes = ChangeDetectionService.osChanges(
        List.of(host("10.0.0.5", "AA:BB:CC:00:00:01")), List.of(host("10.0.0.9", "aa:bb:cc:00:00:01")),
        List.of(os("10.0.0.5", "Windows", "10 or 11", "win", 80, false)),
        List.of(os("10.0.0.9", "Linux", "4.x-6.x", "unix", 80, false)), RULES);
    assertThat(changes).singleElement().satisfies(c -> {
      assertThat(c.from()).isEqualTo("Windows 10 or 11");
      assertThat(c.to()).isEqualTo("Linux 4.x-6.x");
      assertThat(c.toIp()).isEqualTo("10.0.0.9");
    });
  }

  @Test
  void anotherVersion_anotherSpellingOfOneOs_aFuzzyOrWeakGuessIsNoChange() {
    var hosts = List.of(host("10.0.0.5", "aa:bb:cc:00:00:01"));
    assertThat(ChangeDetectionService.osChanges(hosts, hosts,
        List.of(os("10.0.0.5", "Windows", "7 or 8", "win", 65, false)),
        List.of(os("10.0.0.5", "Windows", "10 or 11", "win", 80, false)), RULES)).isEmpty();
    assertThat(ChangeDetectionService.osChanges(hosts, hosts,
        List.of(os("10.0.0.5", "Mac OS X", "10.x", "unix", 65, false)),
        List.of(os("10.0.0.5", "MacOS X", "10.9", "unix", 65, false)), RULES)).isEmpty();
    assertThat(ChangeDetectionService.osChanges(hosts, hosts,
        List.of(os("10.0.0.5", "Windows", "XP", "win", 65, false)),
        List.of(os("10.0.0.5", "Linux", "2.6.x", "unix", 45, true)), RULES)).isEmpty();
  }

  /** A router's MAC fronts many addresses, and an outside address isn't a device here. */
  @Test
  void aMacOnSeveralAddresses_orOutsideTheNetwork_isNotADevice() {
    var gateway = List.of(host("203.0.113.5", "aa:bb:cc:00:00:fe"), host("198.51.100.7", "aa:bb:cc:00:00:fe"));
    var gateway2 = List.of(host("198.51.100.7", "aa:bb:cc:00:00:fe"));
    assertThat(ChangeDetectionService.osChanges(gateway, gateway2,
        List.of(os("203.0.113.5", "Windows", "10 or 11", "win", 80, false)),
        List.of(os("198.51.100.7", "Linux", "4.x-6.x", "unix", 80, false)), RULES)).isEmpty();
  }
}
