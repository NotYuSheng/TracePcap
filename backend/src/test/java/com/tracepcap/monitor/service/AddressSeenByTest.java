package com.tracepcap.monitor.service;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Set;
import org.junit.jupiter.api.Test;

/** How a device was seen holding each address (#1681): a lease, an ARP claim, or traffic alone. */
class AddressSeenByTest {

  @Test
  void eachSnapshotsEvidenceIsKept_andTrafficIsWhatsLeftWhenNothingElseTiesThem() {
    var a = new NetworkDeviceService.Acc("aa:bb:cc:dd:ee:01");
    a.seenBy("10.0.0.5", Set.of("dhcp"));
    a.seenBy("10.0.0.5", Set.of("arp"));
    a.seenBy("10.0.0.9", null);
    assertThat(a.seenBy.get("10.0.0.5")).containsExactlyInAnyOrder("dhcp", "arp");
    assertThat(a.seenBy.get("10.0.0.9")).containsExactly("traffic");
    assertThat(NetworkDeviceService.BINDING_ORDER).containsExactly("dhcp", "arp", "traffic");
  }
}
