package com.tracepcap.analysis.spi;

import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;

/**
 * Read port for what network devices announced about themselves over LLDP and CDP (#1459).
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
      int seenCount) {}

  /** What was announced for one host; empty when nothing was. */
  List<LinkAnnouncement> announcementsFor(UUID fileId, String ip);
}
