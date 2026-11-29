package com.tracepcap.common.net;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** One flow key for the parser and every enricher (#426). */
class FlowKeyTest {

  @Test
  void aDirectionKeepsItsOrderAndUpperCasesTheProtocol() {
    assertThat(FlowKey.flowKey("10.0.0.2", 443, "10.0.0.1", 5000, "tcp"))
        .isEqualTo("10.0.0.2:443->10.0.0.1:5000/TCP");
    assertThat(FlowKey.flowKey("10.0.0.1", null, "10.0.0.2", null, null))
        .isEqualTo("10.0.0.1:null->10.0.0.2:null/");
  }

  @Test
  void bothDirectionsShareTheCanonicalKey() {
    String ab = FlowKey.canonicalFlowKey("10.0.0.1", 5000, "10.0.0.2", 443, "TCP");
    assertThat(FlowKey.canonicalFlowKey("10.0.0.2", 443, "10.0.0.1", 5000, "TCP")).isEqualTo(ab);
    assertThat(ab).isEqualTo("10.0.0.1:5000->10.0.0.2:443/TCP");
  }

  @Test
  void onOneAddressTheLowerPortGoesFirstAndAMissingPortLowest() {
    assertThat(FlowKey.canonicalFlowKey("127.0.0.1", 8080, "127.0.0.1", 50000, "TCP"))
        .isEqualTo("127.0.0.1:8080->127.0.0.1:50000/TCP");
    assertThat(FlowKey.canonicalFlowKey("127.0.0.1", 50000, "127.0.0.1", 8080, "TCP"))
        .isEqualTo("127.0.0.1:8080->127.0.0.1:50000/TCP");
    assertThat(FlowKey.canonicalFlowKey("127.0.0.1", 7, "127.0.0.1", null, "ICMP"))
        .isEqualTo("127.0.0.1:null->127.0.0.1:7/ICMP");
  }

  @Test
  void ipv6AddressesAreKeyedAsWritten() {
    assertThat(FlowKey.canonicalFlowKey("fd00::2", 443, "fd00::1", 5000, "TCP"))
        .isEqualTo("fd00::1:5000->fd00::2:443/TCP");
  }

  @Test
  void theIpPairIsTheSameEitherWayRound() {
    assertThat(FlowKey.ipPairKey("10.0.0.2", "10.0.0.1")).isEqualTo("IPPAIR:10.0.0.1<->10.0.0.2");
    assertThat(FlowKey.ipPairKey("10.0.0.1", "10.0.0.2")).isEqualTo("IPPAIR:10.0.0.1<->10.0.0.2");
  }
}
