package com.tracepcap.common.net;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/** The address value type (#1342): one value per address, and every answer from its owner. */
class IpAddressTest {

  @Test
  void twoSpellingsOfOneAddressAreOneValue() {
    assertThat(IpAddress.of("FD00:0:0::1")).isEqualTo(IpAddress.of("fd00::1"));
    assertThat(IpAddress.of("fd00:0000::0001").text()).isEqualTo("fd00::1");
    assertThat(IpAddress.of("10.0.0.01")).isEqualTo(IpAddress.of("10.0.0.1"));
    assertThat(IpAddress.of("FE80::1%eth0").text()).isEqualTo("fe80::1%eth0");
  }

  @Test
  void aZoneIsPartOfTheValue() {
    // The same link-local address on two links is two machines (#1357).
    assertThat(IpAddress.of("fe80::1%eth0")).isNotEqualTo(IpAddress.of("fe80::1%eth1"));
    assertThat(IpAddress.of("fe80::1%eth0")).isNotEqualTo(IpAddress.of("fe80::1"));
    assertThat(IpAddress.of("fe80::1%eth0").isLinkLocal()).isTrue();
  }

  @Test
  void anythingButAnAddressLiteralIsRefused() {
    assertThat(IpAddress.parse("printer.local")).isEmpty();
    assertThat(IpAddress.parse("10.0.0.0/8")).isEmpty();
    assertThat(IpAddress.parse("aa:bb:cc:dd:ee:ff")).isEmpty();
    assertThat(IpAddress.parse(null)).isEmpty();
    assertThat(IpAddress.parse(" ")).isEmpty();
    assertThatThrownBy(() -> IpAddress.of("10.1")).isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void answersComeFromTheirOwners() {
    for (String ip : List.of("10.0.0.5", "8.8.8.8", "0.0.0.0", "::", "fe80::1", "169.254.1.1",
        "127.0.0.1", "::1", "224.0.0.18", "255.255.255.255", "fd00::1", "2001:db8::1")) {
      IpAddress a = IpAddress.of(ip);
      assertThat(a.isHost()).as(ip).isEqualTo(IpLocality.isHostAddress(ip));
      assertThat(a.isUnspecified()).as(ip).isEqualTo(IpLocality.isUnspecified(ip));
      assertThat(a.isLinkLocal()).as(ip).isEqualTo(IpLocality.isLinkLocal(ip));
      assertThat(a.isLoopback()).as(ip).isEqualTo(IpLocality.isLoopback(ip));
      assertThat(a.isLocal(LocalityRules.RFC_ONLY)).as(ip).isEqualTo(LocalityRules.RFC_ONLY.isLocal(ip));
    }
  }

  @Test
  void localityUsesTheRulesItIsGiven() {
    LocalityRules onlyOurs = ip -> ip.startsWith("203.0.113.");
    assertThat(IpAddress.of("203.0.113.7").isLocal(onlyOurs)).isTrue();
    assertThat(IpAddress.of("10.0.0.1").isLocal(onlyOurs)).isFalse();
  }

  @Test
  void cidrMembershipAndFamily() {
    CidrBlock net = CidrBlock.parse("fd00::/64").orElseThrow();
    assertThat(IpAddress.of("fd00::42").isIn(net)).isTrue();
    assertThat(IpAddress.of("fd01::42").isIn(net)).isFalse();
    assertThat(IpAddress.of("fd00::42").isIpv6()).isTrue();
    assertThat(IpAddress.of("10.0.0.1").isIpv6()).isFalse();
    assertThat(IpAddress.of("::ffff:10.0.0.1")).as("IPv4-mapped reads as IPv4").isEqualTo(IpAddress.of("10.0.0.1"));
    assertThat(IpAddress.of("10.0.0.1").bytes()).hasSize(4);
  }

  @Test
  void serialisesAsItsText() throws Exception {
    var json = new com.fasterxml.jackson.databind.ObjectMapper();
    assertThat(json.writeValueAsString(IpAddress.of("fd00::1"))).isEqualTo("\"fd00::1\"");
    assertThat(json.readValue("\"FD00:0::1\"", IpAddress.class)).isEqualTo(IpAddress.of("fd00::1"));
  }

  @Test
  void sortsByValueIpv4First() {
    List<IpAddress> ips = new ArrayList<>(List.of(
        IpAddress.of("fd00::1"), IpAddress.of("10.0.0.10"), IpAddress.of("10.0.0.9"), IpAddress.of("::1")));
    java.util.Collections.sort(ips);
    assertThat(ips).extracting(IpAddress::text).containsExactly("10.0.0.9", "10.0.0.10", "::1", "fd00::1");
  }
}
