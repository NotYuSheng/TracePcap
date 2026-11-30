package com.tracepcap.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** Reading a frame's 802.1Q VLAN from tshark's vlan.id field (#464). */
class TsharkVlanTest {

  @Test
  void oneTagTwoTagsAndNone() {
    assertThat(TsharkEnrichmentService.firstVlan("20")).isEqualTo(20);
    assertThat(TsharkEnrichmentService.firstVlan("100,20")).as("QinQ: the outer tag").isEqualTo(100);
    assertThat(TsharkEnrichmentService.firstVlan("")).isNull();
    assertThat(TsharkEnrichmentService.firstVlan(null)).isNull();
    assertThat(TsharkEnrichmentService.firstVlan("4096")).as("out of range").isNull();
    assertThat(TsharkEnrichmentService.firstVlan("x")).isNull();
  }
}
