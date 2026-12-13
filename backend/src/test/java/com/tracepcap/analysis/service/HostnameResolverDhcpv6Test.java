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
}
