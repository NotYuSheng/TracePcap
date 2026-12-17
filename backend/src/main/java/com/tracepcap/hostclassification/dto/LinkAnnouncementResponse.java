package com.tracepcap.hostclassification.dto;

import java.time.LocalDateTime;
import java.util.List;
import lombok.Builder;
import lombok.Value;

/**
 * What a network device on a host announced about itself over LLDP or CDP (#1459), or a bridge
 * sending spanning-tree BPDUs (#1463). Reported by the device, and nothing checks it.
 */
@Value
@Builder
public class LinkAnnouncementResponse {
  /** {@code LLDP}, {@code CDP} or {@code STP}. */
  String protocol;
  /**
   * How the host was found: {@code management-address} (the device gave this address) or {@code
   * mac} (this address's traffic came from the MAC that sent the announcement).
   */
  String matchedBy;
  /** The MAC that sent it. */
  String mac;
  /** The device's configured name. */
  String systemName;
  /** LLDP's system description: often the model and software in one line. */
  String description;
  /** CDP's platform: the model. */
  String platform;
  /** CDP's software version. */
  String software;
  /** The port it announced from, as it names it ({@code GigabitEthernet1/0/24}). */
  String portId;
  String portDescription;
  List<String> managementAddresses;
  /** The VLAN untagged traffic on that port belongs to; for STP, the VLAN the BPDUs were for. */
  Integer nativeVlan;
  /** What it says it is: router, bridge, access-point, phone, repeater, cable-modem, station-only. */
  List<String> capabilities;
  LocalDateTime firstSeen;
  LocalDateTime lastSeen;
  int seenCount;
  /** For STP: the root bridge its BPDUs name, priority/extension/MAC. */
  String stpRoot;
}
