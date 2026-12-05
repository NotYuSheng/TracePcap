package com.tracepcap.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

/** JA4 from Suricata's tls records and Host/User-Agent from its http records fill gaps (#599). */
class SuricataHttpJa4Test {

  private final SuricataService suricata = new SuricataService(new SuricataEngine());

  private static final String TLS =
      "{\"event_type\":\"tls\",\"src_ip\":\"10.0.0.5\",\"src_port\":50000,\"dest_ip\":\"93.184.216.34\","
          + "\"dest_port\":443,\"proto\":\"TCP\",\"tls\":{\"sni\":\"example.com\","
          + "\"ja4\":\"t13d1516h2_8daaf6152771_02713d6af862\",\"ja3\":{\"hash\":\"aaaa\"}}}";

  private static String http(String host, String agent) {
    return "{\"event_type\":\"http\",\"src_ip\":\"10.0.0.5\",\"src_port\":50001,\"dest_ip\":\"93.184.216.34\","
        + "\"dest_port\":80,\"proto\":\"TCP\",\"http\":{\"hostname\":\"" + host + "\","
        + "\"http_user_agent\":\"" + agent + "\",\"url\":\"/\"}}";
  }

  private static PcapParserService.ConversationInfo conv(int srcPort, int dstPort) {
    PcapParserService.ConversationInfo c = new PcapParserService.ConversationInfo();
    c.setSrcIp("10.0.0.5");
    c.setSrcPort(srcPort);
    c.setDstIp("93.184.216.34");
    c.setDstPort(dstPort);
    c.setProtocol("TCP");
    return c;
  }

  @Test
  void ja4FillsWhatNdpiLeftEmptyAndNeverReplacesIt() {
    SuricataService.Eve eve = SuricataService.Eve.empty();
    suricata.parseEveLine(TLS, eve);
    var empty = conv(50000, 443);
    var fromNdpi = conv(50000, 443);
    fromNdpi.setJa4Client("t13d_from_ndpi");
    suricata.apply(eve, List.of(empty, fromNdpi));
    assertThat(empty.getJa4Client()).isEqualTo("t13d1516h2_8daaf6152771_02713d6af862");
    assertThat(fromNdpi.getJa4Client()).isEqualTo("t13d_from_ndpi");
  }

  @Test
  void httpRecordsFillTheHostnameAndAddAgentsTsharkDidntSee() {
    SuricataService.Eve eve = SuricataService.Eve.empty();
    suricata.parseEveLine(http("example.com", "curl/8.0"), eve);
    suricata.parseEveLine(http("example.com", "Mozilla/5.0"), eve);
    var c = conv(50001, 80);
    c.setHttpUserAgents(new ArrayList<>(List.of("curl/8.0"))); // tshark already had this one
    suricata.apply(eve, List.of(c));
    assertThat(c.getHostname()).isEqualTo("example.com");
    assertThat(c.getHttpUserAgents()).containsExactly("curl/8.0", "Mozilla/5.0");
  }

  @Test
  void aHostnameAlreadySetIsKept() {
    SuricataService.Eve eve = SuricataService.Eve.empty();
    suricata.parseEveLine(http("example.com", "x"), eve);
    var c = conv(50001, 80);
    c.setHostname("from-sni.example");
    suricata.apply(eve, List.of(c));
    assertThat(c.getHostname()).isEqualTo("from-sni.example");
  }

  @Test
  void atMostTenAgentsPerFlow() {
    SuricataService.Eve eve = SuricataService.Eve.empty();
    for (int i = 0; i < 15; i++) suricata.parseEveLine(http("h", "agent-" + i), eve);
    var c = conv(50001, 80);
    suricata.apply(eve, List.of(c));
    assertThat(c.getHttpUserAgents()).hasSize(SuricataService.MAX_HTTP_AGENTS);
  }

  @Test
  void suricataAddsAgentsOnlyWhileTheConversationHasFewerThanTen() {
    var c = conv(50001, 80);
    List<String> nine = new ArrayList<>();
    for (int i = 0; i < 9; i++) nine.add("tshark-" + i);
    c.setHttpUserAgents(nine);
    var r = new SuricataService.HttpRecord(null, new java.util.LinkedHashSet<>(List.of("s1", "s2", "s3")));
    SuricataService.fillHttp(c, r);
    assertThat(c.getHttpUserAgents()).hasSize(10).contains("s1").doesNotContain("s2");
  }

  @Test
  void anAgentTsharkStoredWithSpacesIsNotAddedAgain() {
    var c = conv(50001, 80);
    c.setHttpUserAgents(new ArrayList<>(List.of("curl/8.0 ")));
    SuricataService.fillHttp(c, new SuricataService.HttpRecord(null, new java.util.LinkedHashSet<>(List.of("curl/8.0"))));
    assertThat(c.getHttpUserAgents()).containsExactly("curl/8.0 ");
  }

  @Test
  void aLaterRecordSuppliesTheHostWhenTheFirstHadNone() {
    SuricataService.Eve eve = SuricataService.Eve.empty();
    suricata.parseEveLine(http("", "a"), eve);
    suricata.parseEveLine(http("later.example", "b"), eve);
    var c = conv(50001, 80);
    suricata.apply(eve, List.of(c));
    assertThat(c.getHostname()).isEqualTo("later.example");
  }

  @Test
  void ja4IsTurnedOnInBothWaysOfRunningSuricata() {
    assertThat(SuricataService.SHARED_SETTINGS).contains(SuricataService.JA4_ON);
  }
}
