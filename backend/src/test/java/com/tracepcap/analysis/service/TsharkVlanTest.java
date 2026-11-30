package com.tracepcap.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.common.net.TsharkFields;
import java.util.List;
import org.junit.jupiter.api.Test;

/** A frame's VLAN, from tshark's fields to the conversation (#464). */
class TsharkVlanTest {

  private final TsharkEnrichmentService service = new TsharkEnrichmentService();

  @Test
  void oneTagIsReadAndReservedValuesAreNot() {
    assertThat(TsharkFields.vlanId("20")).isEqualTo(20);
    assertThat(TsharkFields.vlanId("20,30")).isEqualTo(20);
    assertThat(TsharkFields.vlanId("0")).as("priority-tagged, no VLAN").isNull();
    assertThat(TsharkFields.vlanId("4095")).as("reserved").isNull();
    assertThat(TsharkFields.vlanId("")).isNull();
    assertThat(TsharkFields.vlanId(null)).isNull();
    assertThat(TsharkFields.vlanId("x")).isNull();
  }

  /** One tab-separated tshark row, fields as in the enrichment pass. */
  private static String row(int sport, int dport, String vlan, String svid) {
    return String.join("\t", "10.0.0.5", "10.0.0.9", "", "", String.valueOf(sport), String.valueOf(dport),
        "", "", "6", "", "eth:ethertype:vlan:ip:tcp:http", "", vlan, svid);
  }

  private static PcapParserService.ConversationInfo conv(int sport, int dport) {
    PcapParserService.ConversationInfo c = new PcapParserService.ConversationInfo();
    c.setSrcIp("10.0.0.5");
    c.setSrcPort(sport);
    c.setDstIp("10.0.0.9");
    c.setDstPort(dport);
    c.setProtocol("TCP");
    c.setTransport("TCP");
    return c;
  }

  private void read(TsharkEnrichmentService.TsharkPass pass, String... rows) {
    for (String r : rows) service.parseLine(r, pass.flowFreq, pass.ipPairFreq, pass.userAgentMap, pass.vlanMap, pass.fragmentMap);
  }

  @Test
  void aTaggedFlowsVlanReachesItsConversation() {
    var pass = new TsharkEnrichmentService.TsharkPass();
    read(pass, row(5000, 80, "20", ""), row(5000, 80, "20", ""));
    var c = conv(5000, 80);
    service.applyPass(pass, List.of(c));
    assertThat(c.getVlanId()).isEqualTo(20);
  }

  @Test
  void the8021adOuterTagNamesTheNetwork() {
    var pass = new TsharkEnrichmentService.TsharkPass();
    read(pass, row(5001, 80, "20", "100"));
    var c = conv(5001, 80);
    service.applyPass(pass, List.of(c));
    assertThat(c.getVlanId()).isEqualTo(100);
  }

  @Test
  void aFlowSeenOnTwoVlansGetsNone() {
    var pass = new TsharkEnrichmentService.TsharkPass();
    read(pass, row(5002, 80, "10", ""), row(5002, 80, "20", ""));
    var c = conv(5002, 80);
    service.applyPass(pass, List.of(c));
    assertThat(c.getVlanId()).isNull();
  }

  @Test
  void untaggedAndPriorityTaggedFramesLeaveItEmpty() {
    var pass = new TsharkEnrichmentService.TsharkPass();
    read(pass, row(5003, 80, "", ""), row(5004, 80, "0", ""));
    var a = conv(5003, 80);
    var b = conv(5004, 80);
    service.applyPass(pass, List.of(a, b));
    assertThat(a.getVlanId()).isNull();
    assertThat(b.getVlanId()).isNull();
  }

  /** A row whose reassembled datagram came in {@code v4} IPv4 fragments (#345). */
  private static String fragmentedRow(int sport, int dport, String v4) {
    return String.join("\t", "10.0.0.5", "10.0.0.9", "", "", "", "", String.valueOf(sport),
        String.valueOf(dport), "17", "", "eth:ethertype:ip:udp:dns", "", "", "", v4, "");
  }

  @Test
  void fragmentCountsAddUpOnTheFlowTheyBelongTo() {
    var pass = new TsharkEnrichmentService.TsharkPass();
    read(pass, fragmentedRow(5353, 53, "3"), fragmentedRow(5353, 53, "2"), fragmentedRow(5353, 53, ""));
    var c = conv(5353, 53);
    c.setProtocol("UDP");
    c.setTransport("UDP");
    var plain = conv(5000, 80);
    service.applyPass(pass, java.util.List.of(c, plain));
    assertThat(c.getFragmentedPackets()).isEqualTo(5);
    assertThat(plain.getFragmentedPackets()).isNull();
  }
}
