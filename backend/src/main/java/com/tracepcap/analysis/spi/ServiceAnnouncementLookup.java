package com.tracepcap.analysis.spi;

import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Read port for what devices announce they are over mDNS / DNS-SD, SSDP and WS-Discovery (#1458,
 * #343, #1460). <b>REPORTED</b>: the device says it, and nothing checks it.
 */
public interface ServiceAnnouncementLookup {

  /**
   * What one host announced over one protocol.
   *
   * @param protocol {@code mDNS}, {@code SSDP}, {@code WS-Discovery}, {@code NetBIOS}, {@code SNMP},
   *     {@code OSPF} or {@code EIGRP}
   * @param kind Printer, Camera, Media device, Smart home, Phone or tablet, Computer, File sharing,
   *     Router, Domain controller, Server, Network device, UPS; null when its services don't say
   * @param services the service or device types it announced ({@code _ipp._tcp},
   *     {@code urn:schemas-upnp-org:device:MediaRenderer:1}, {@code dn:NetworkVideoTransmitter})
   * @param details its TXT keys, SSDP headers (server, location, usn) or ONVIF scopes
   * @param seen how many announcements
   */
  record ServiceAnnouncement(
      String protocol, String kind, String model, String name, List<String> services,
      Map<String, String> details, int seen) {}

  List<ServiceAnnouncement> announcementsFor(UUID fileId, String ip);

  /** One host's announcement over one protocol. */
  record HostAnnouncement(String ip, ServiceAnnouncement announcement) {}

  /** A capture's announcements over one protocol, every host's: its SNMP agents (#1462). */
  List<HostAnnouncement> announcementsByProtocol(UUID fileId, String protocol);

  /**
   * A router announcing itself with OSPF or EIGRP hellos (#1463).
   *
   * @param routerId OSPF's router ID, which stays with the router whatever address it uses; null
   *     for EIGRP
   */
  record Router(String ip, String protocol, String routerId) {}

  /** The routers a capture's routing hellos came from; empty when it had none. */
  List<Router> routers(UUID fileId);
}
