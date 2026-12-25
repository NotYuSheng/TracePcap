package com.tracepcap.analysis.spi;

import com.tracepcap.analysis.dto.occupancy.DeviceMoveDto;
import com.tracepcap.analysis.dto.occupancy.HostOccupancyResponse;
import com.tracepcap.analysis.dto.segments.NetworkSegmentsResponse;
import java.util.List;
import java.util.UUID;

/**
 * Who was where in a capture, for modules outside analysis (the report): its networks from DHCP,
 * the addresses more than one device held in turn, and the devices that moved address.
 */
public interface CaptureNetworkLookup {

  /** Its networks, with their clients and the clients nobody answered. */
  NetworkSegmentsResponse networks(UUID fileId);

  /** Every address more than one device held, each device with its stretch. */
  List<HostOccupancyResponse.ReusedAddress> sharedAddresses(UUID fileId);

  /** Devices seen on one address, then another. */
  List<DeviceMoveDto> moves(UUID fileId);

  /**
   * Each address's network label: its clients, and its routers (marked as such by {@link
   * #isRouterOf}). A link-local router address (fe80::1) is on every VLAN, so it names none.
   */
  static java.util.Map<String, String> networkByIp(NetworkSegmentsResponse networks) {
    java.util.Map<String, String> out = new java.util.HashMap<>();
    if (networks == null || networks.segments() == null) return out;
    for (var s : networks.segments()) {
      if (s.clients() != null) for (var c : s.clients()) if (c.ip() != null) out.putIfAbsent(c.ip(), s.label());
      if (s.routers() != null) {
        for (String r : s.routers()) {
          if (r != null && !com.tracepcap.common.net.IpLocality.isLinkLocal(r)) out.putIfAbsent(r, s.label());
        }
      }
    }
    return out;
  }

  /** Whether the address is a router (gateway) of one of the capture's networks. */
  static boolean isRouterOf(NetworkSegmentsResponse networks, String ip) {
    if (networks == null || networks.segments() == null || ip == null) return false;
    return networks.segments().stream().anyMatch(s -> s.routers() != null && s.routers().contains(ip));
  }
}
