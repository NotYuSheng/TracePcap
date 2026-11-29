package com.tracepcap.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.analysis.service.CaptureLinkTypes.LinkType;
import com.tracepcap.analysis.service.SuricataService.CaptureStats;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Telling a pcapng that mixes link types apart, from capinfos -I (#1273). */
class CaptureLinkTypesTest {

  private static final String MIXED = """
      File name:           mixed.pcapng
      Number of interfaces in file: 3
      Interface #0 info:
                           Encapsulation = Ethernet (1 - ether)
                           Capture length = 65535
                           Number of packets = 38
      Interface #1 info:
                           Encapsulation = Raw IP (7 - rawip)
                           Capture length = 65535
                           Number of packets = 39427
      Interface #2 info:
                           Encapsulation = Ethernet (1 - ether)
                           Number of packets = 2
      """;

  @Test
  void eachLinkTypeOnceWithItsInterfacesPacketsSummed() {
    assertThat(CaptureLinkTypes.linkTypes(MIXED))
        .containsExactly(new LinkType(1, "ether", 40), new LinkType(7, "rawip", 39427));
  }

  @Test
  void oneLinkTypeIsNotMixed() {
    String single = """
        Interface #0 info:
                             Encapsulation = Linux cooked-mode capture v1 (25 - linux-sll)
                             Number of packets = 5
        """;
    assertThat(CaptureLinkTypes.linkTypes(single)).containsExactly(new LinkType(25, "linux-sll", 5));
    assertThat(CaptureLinkTypes.linkTypes("")).isEmpty();
  }

  @Test
  void onlyPcapngIsChecked(@TempDir Path dir) throws Exception {
    Path pcapng = dir.resolve("a.pcapng");
    Files.write(pcapng, new byte[] {0x0A, 0x0D, 0x0D, 0x0A, 0, 0, 0, 0});
    Path pcap = dir.resolve("a.pcap");
    Files.write(pcap, new byte[] {(byte) 0xD4, (byte) 0xC3, (byte) 0xB2, (byte) 0xA1});
    assertThat(CaptureLinkTypes.isPcapng(pcapng.toFile())).isTrue();
    assertThat(CaptureLinkTypes.isPcapng(pcap.toFile())).isFalse();
    // A plain pcap is used as it is, with no tool run.
    File f = pcap.toFile();
    assertThat(CaptureLinkTypes.readableParts(f, dir)).containsExactly(f);
  }

  @Test
  void splitRunsCountersAddUp() {
    CaptureStats a = new CaptureStats(38L, 0L, 2L, null, 0L, 0L);
    CaptureStats b = new CaptureStats(39427L, 3L, 300L, 5L, null, 0L);
    assertThat(CaptureStats.sum(a, b)).isEqualTo(new CaptureStats(39465L, 3L, 302L, 5L, 0L, 0L));
    assertThat(CaptureStats.sum(null, b)).isEqualTo(b);
    assertThat(CaptureStats.sum(a, null)).isEqualTo(a);
  }
}
