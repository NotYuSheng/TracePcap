package com.tracepcap.analysis.spi;

import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;

/**
 * Read port for what network devices announced about themselves over LLDP and CDP (#1459), and
 * the bridges sending spanning-tree BPDUs (#1463).
 * <b>REPORTED</b>: the device says it, and nothing checks it.
 */
public interface LinkAnnouncementLookup {

  /**
   * One device's announcements, placed on a host.
   *
   * @param matchedBy {@code management-address} (it gave this address) or {@code mac} (this
   *     address's traffic came from the MAC that sent it)
   * @param capabilities what it says it is: router, bridge, access-point, phone, repeater,
   *     cable-modem, station-only
   */
  record LinkAnnouncement(
      String protocol,
      String matchedBy,
      String mac,
      String systemName,
      String description,
      String platform,
      String software,
      String portId,
      String portDescription,
      List<String> managementAddresses,
      Integer nativeVlan,
      List<String> capabilities,
      LocalDateTime firstSeen,
      LocalDateTime lastSeen,
      int seenCount,
      String stpRoot) {}

  /**
   * The spanning-tree root of one VLAN in a capture (#1463): the bridge its BPDUs name as root,
   * {@code priority/extension/MAC}. {@code vlan} is null for a spanning tree that isn't per-VLAN.
   *
   * @param bridges how many bridges named it
   */
  record SpanningTreeRoot(Integer vlan, String root, int bridges) {}

  /** Each VLAN's spanning-tree root in the capture; empty when it carried no BPDUs. */
  List<SpanningTreeRoot> spanningTreeRoots(UUID fileId);

  /** What was announced for one host; empty when nothing was. */
  List<LinkAnnouncement> announcementsFor(UUID fileId, String ip);

  /** Every host's announcements, by host address, in one query (#1665: the board and the chat). */
  java.util.Map<String, List<LinkAnnouncement>> announcementsByIp(UUID fileId);
}
