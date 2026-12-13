package com.tracepcap.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import org.junit.jupiter.api.Test;

/** DHCPv6's client FQDN (option 39) as a hostname source (#1463). */
class HostnameResolverDhcpv6Test {

  private static boolean tshark() {
    try {
      return new ProcessBuilder("tshark", "--version").start().waitFor() == 0;
    } catch (Exception e) {
      return false;
    }
  }

  /** The client sends from its link-local address; the name goes on the address it asks for. */
  @Test
  void aDhcpv6ClientsFqdnNamesTheAddressItTakes() {
    assumeTrue(tshark(), "tshark not installed");
    var claims = new HostnameResolverService().resolve(new File("src/test/resources/fixtures/infra-hellos.pcap"));
    assertThat(claims).anySatisfy(c -> {
      assertThat(c.ip()).isEqualTo("2001:db8:10::42");
      assertThat(c.hostname()).isEqualTo("laptop-six.corp.example");
      assertThat(c.source()).isEqualTo(HostnameResolverService.SOURCE_DHCP);
    });
  }

  private static java.util.List<HostnameResolverService.Claim> parse(String type, String ia, String src) {
    var out = new java.util.concurrent.ConcurrentHashMap<HostnameResolverService.Claim, Boolean>();
    String[] row = new String[HostnameResolverService.FIELDS.length];
    java.util.Arrays.fill(row, "");
    row[0] = "DHCPv6";
    row[1] = src;
    row[12] = "laptop-six.corp.example.";
    row[13] = ia;
    row[14] = type;
    new HostnameResolverService().parseRow(row, out);
    return java.util.List.copyOf(out.keySet());
  }

  /** Only a client's own Solicit / Request / Renew / Rebind naming an address it takes. */
  @Test
  void aDeclineAServersReplyARelayOrNoAddressNamesNoOne() {
    assertThat(parse("3", "2001:db8:10::42", "fe80::1")).hasSize(1);
    assertThat(parse("9", "2001:db8:10::42", "fe80::1")).isEmpty(); // Decline: another host has it
    assertThat(parse("7", "2001:db8:10::42", "2001:db8::53")).isEmpty(); // a server's Reply
    assertThat(parse("12", "", "2001:db8::1")).isEmpty(); // a relay's forward
    assertThat(parse("1", "", "fe80::1")).isEmpty(); // a Solicit with no address: not on its link-local
  }
}
