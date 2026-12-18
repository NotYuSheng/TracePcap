package com.tracepcap.monitor.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.analysis.spi.LinkAnnouncementLookup.SpanningTreeRoot;
import com.tracepcap.analysis.spi.ServiceAnnouncementLookup.Router;
import java.util.List;
import org.junit.jupiter.api.Test;

/** A new spanning-tree root, and a router the network hadn't shown before (#1463). */
class InfrastructureChangeDetectionTest {

  private static final String CORE = "4096/0/00:1a:2b:00:00:01";
  private static final String ROGUE = "0/0/de:ad:be:ef:00:01";

  @Test
  void aVlansRootChanging_isRaised_withBeforeAndAfter() {
    var changes = ChangeDetectionService.rootChanges(
        List.of(new SpanningTreeRoot(null, CORE, 4), new SpanningTreeRoot(10, CORE, 2)),
        List.of(new SpanningTreeRoot(null, ROGUE, 4), new SpanningTreeRoot(10, CORE, 2)));
    assertThat(changes).containsExactly(new ChangeDetectionService.RootChange(null, CORE, ROGUE));
  }

  @Test
  void aVlanOnlyOneCaptureSaw_isNotAChange() {
    // A capture taken elsewhere (no BPDUs), or a VLAN that's new: nothing to compare.
    assertThat(ChangeDetectionService.rootChanges(List.of(), List.of(new SpanningTreeRoot(null, ROGUE, 1)))).isEmpty();
    assertThat(ChangeDetectionService.rootChanges(
        List.of(new SpanningTreeRoot(10, CORE, 1)), List.of(new SpanningTreeRoot(20, ROGUE, 1)))).isEmpty();
  }

  @Test
  void aRouterNeitherByIdNorAddressBefore_isNew() {
    var before = List.of(new Router("10.0.0.1", "OSPF", "1.1.1.1"), new Router("10.0.0.3", "EIGRP", null));
    var after = List.of(
        new Router("10.0.0.1", "OSPF", "1.1.1.1"),
        new Router("10.0.9.1", "OSPF", "1.1.1.1"), // the same router, readdressed: its ID is known
        new Router("10.0.0.3", "EIGRP", null),
        new Router("10.0.0.66", "OSPF", "6.6.6.6"),
        new Router("10.0.0.66", "EIGRP", null)); // one event per address, whichever protocols
    assertThat(ChangeDetectionService.newRouters(before, after))
        .containsExactly(new Router("10.0.0.66", "OSPF", "6.6.6.6"));
  }

  @Test
  void noHellosInThePreviousCapture_meansNothingToCompare() {
    assertThat(ChangeDetectionService.newRouters(List.of(), List.of(new Router("10.0.0.1", "OSPF", "1.1.1.1"))))
        .isEmpty();
  }
}
