package com.tracepcap.monitor.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.analysis.spi.HostClassificationLookup.HostFacts;
import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** A device's self-announced name, carried to later snapshots by MAC (#1464). */
class CarriedHostnameTest {

  private static final String MAC = "aa:bb:cc:dd:ee:01";

  private static HostFacts host(String ip, String name, String source, String type) {
    return new HostFacts(ip, MAC, "Dell", name, source, null, null, null, 0, 64, type, 80, List.of(), List.of(),
        null, null, null);
  }

  private static NetworkDeviceService.Acc acc() {
    return new NetworkDeviceService.Acc(MAC);
  }

  private static void see(NetworkDeviceService.Acc a, int n, HostFacts h) {
    a.see(n, UUID.randomUUID(), LocalDateTime.of(2026, 1, n, 9, 0), h, null);
  }

  @Test
  void aNameTheDeviceGaveItselfEarlier_isCarried_andSaysFromWhen() {
    var a = acc();
    see(a, 1, host("10.0.0.5", "LAPTOP-7Q2", "dhcp", "LAPTOP_DESKTOP"));
    see(a, 2, host("10.0.0.5", null, null, "LAPTOP_DESKTOP"));
    see(a, 3, host("10.0.0.9", null, null, "LAPTOP_DESKTOP"));
    assertThat(a.name).isEqualTo("LAPTOP-7Q2");
    assertThat(a.carried).isTrue();
    assertThat(a.announcedSnapshot).isEqualTo(1);
    assertThat(a.announcedSource).isEqualTo("dhcp");
  }

  @Test
  void aNameObservedNowBeatsACarriedOne_andANewSelfAnnouncedNameReplacesIt() {
    var a = acc();
    see(a, 1, host("10.0.0.5", "LAPTOP-7Q2", "mdns", null));
    see(a, 2, host("10.0.0.5", "laptop.corp.example", "reverse_dns", null));
    assertThat(a.name).isEqualTo("laptop.corp.example");
    assertThat(a.carried).isFalse();
    see(a, 3, host("10.0.0.5", "LAPTOP-NEW", "nbns", null));
    see(a, 4, host("10.0.0.5", null, null, null));
    assertThat(a.name).as("the newest self-announced name").isEqualTo("LAPTOP-NEW");
  }

  @Test
  void onlySelfAnnouncedNamesTravel_notReverseDnsOrCertificates() {
    var a = acc();
    see(a, 1, host("10.0.0.5", "host-5.isp.example", "reverse_dns", null));
    see(a, 2, host("10.0.0.5", null, null, null));
    assertThat(a.name).isEqualTo("10.0.0.5");
    assertThat(a.carried).isFalse();
  }

  @Test
  void aRoutersOrAGatewaysMac_carriesNothing() {
    var r = acc();
    see(r, 1, host("10.0.0.1", "edge-rtr", "dhcp", "ROUTER"));
    see(r, 2, host("10.0.0.1", null, null, "ROUTER"));
    assertThat(r.carried).isFalse();

    var g = acc();
    see(g, 1, host("10.0.0.1", "gw", "dhcp", null));
    for (String ip : List.of("8.8.8.8", "1.1.1.1", "9.9.9.9")) see(g, 2, host(ip, null, null, null));
    assertThat(g.carried).as("behind three addresses at once: a gateway's MAC").isFalse();
  }

  @Test
  void aLaterAddressOfTheSameMac_doesntUndoANameObservedInTheSameSnapshot() {
    var a = acc();
    see(a, 1, host("10.0.0.5", "DOCK-PC", "dhcp", null));
    see(a, 1, host("10.0.0.6", null, null, null));
    assertThat(a.name).isEqualTo("DOCK-PC");
    assertThat(a.ipsInLatest).containsExactly("10.0.0.5", "10.0.0.6");
  }

  @Test
  void everyNameItHad_isKeptWithWhenAndHow_notOnlyTheLatest() {
    var a = acc();
    see(a, 1, host("10.0.0.5", "LAPTOP-7Q2", "dhcp", null));
    see(a, 2, host("10.0.0.5", "LAPTOP-7Q2", "dhcp", null));
    see(a, 3, host("10.0.0.5", null, null, null));
    see(a, 4, host("10.0.0.5", "LAPTOP-NEW", "nbns", null));
    assertThat(a.names).containsOnlyKeys("LAPTOP-7Q2", "LAPTOP-NEW");
    assertThat(a.names.get("LAPTOP-7Q2")).containsExactly(1, 2);
    assertThat(a.names.get("LAPTOP-NEW")).containsExactly(4, 4);
    assertThat(a.nameSources).containsEntry("LAPTOP-NEW", "nbns");
    assertThat(a.names).as("a carried name isn't a sighting").doesNotContainKey("10.0.0.5");
  }
}
