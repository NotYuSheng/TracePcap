package com.tracepcap.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.tracepcap.analysis.service.OsFingerprintResolverService.Guess;
import com.tracepcap.analysis.service.TcpFingerprints.Side;
import java.io.File;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Each host's OS guess from its handshakes (#1487). */
class OsFingerprintResolverServiceTest {

  private static boolean tshark() {
    try {
      return new ProcessBuilder("tshark", "--version").start().waitFor() == 0;
    } catch (Exception e) {
      return false;
    }
  }

  /** ftp.pcap is an old Wireshark sample: a Windows XP client and server. */
  @Test
  void anOldSampleCapturesClientIsWindowsXp() {
    assumeTrue(tshark(), "tshark not installed");
    List<Guess> g = new OsFingerprintResolverService().resolve(new File("src/test/resources/fixtures/ftp.pcap"));
    assertThat(g).anySatisfy(x -> {
      assertThat(x.ip()).isEqualTo("192.168.0.114");
      assertThat(x.side()).isEqualTo(Side.REQUEST);
      assertThat(x.label()).isEqualTo("Windows XP");
      assertThat(x.source()).isEqualTo("p0f");
      assertThat(x.signature()).isEqualTo("4:128:0:1460:16384,0:mss,nop,nop,sok:df,id+:0");
    });
  }

  @Test
  void aRowBecomesAnObservation() {
    String[] row = {"10.0.0.5", "118", "", "20", "1", "0x1a2b", "0", "0", "0x0002", "0", "0", "0", "1460", "64240", "8",
        "2,1,3,1,1,4", "", "", "0", ""};
    var o = OsFingerprintResolverService.observe(row);
    assertThat(o.side()).isEqualTo(Side.REQUEST);
    assertThat(o.signature()).isEqualTo("4:128:0:1460:64240,8:mss,nop,ws,nop,nop,sok:df,id+:0");
  }

  @Test
  void onlyAClientsWindowsIosOrAndroidCastsAVote_andNeverATool() {
    List<Guess> g = List.of(
        new Guess("10.0.0.5", Side.REQUEST, "Windows", "10 or 11", "win", "s", "tracepcap", 80, false, "", "", 3),
        new Guess("10.0.0.6", Side.REQUEST, "Linux", "4.x-6.x", "unix", "s", "tracepcap", 80, false, "", "", 3),
        new Guess("10.0.0.7", Side.RESPONSE, "Windows", "7", "win", "s", "p0f", 65, false, "", "", 3),
        new Guess("10.0.0.8", Side.REQUEST, "NMap", "SYN scan", "!", "s", "p0f", 65, false, "", "", 3));
    var votes = OsFingerprintResolverService.deviceVotes(g);
    assertThat(votes).containsOnlyKeys("10.0.0.5");
    assertThat(votes.get("10.0.0.5")).singleElement().satisfies(h -> {
      assertThat(h.deviceType()).isEqualTo("LAPTOP_DESKTOP");
      assertThat(h.weight()).isEqualTo(20);
    });
  }

  @Test
  void eceOrCwrOrIpv6EcnIsTheEcnQuirk() {
    String[] syn = {"10.0.0.5", "64", "", "20", "1", "0x1a2b", "0", "0", "0x00c2", "0", "0", "0", "1460", "64240", "7",
        "2,4,8,1,3", "1", "0", "0", ""};
    assertThat(OsFingerprintResolverService.observe(syn).quirks()).contains("ecn");
    String[] v6 = {"fd00::5", "", "64", "", "0", "", "", "0", "0x0002", "0", "0", "0", "1440", "64800", "7",
        "2,4,8,1,3", "1", "0", "0", "2"};
    var o = OsFingerprintResolverService.observe(v6);
    assertThat(o.ver()).isEqualTo(6);
    assertThat(o.quirks()).contains("ecn");
  }

  @Test
  void anIcmpErrorQuotingASynIsNotTheRoutersHandshake() {
    assertThat(OsFingerprintResolverService.FILTER).contains("!icmp").contains("!icmpv6");
  }
}
