package com.tracepcap.hostclassification.controller;

import org.springframework.web.bind.annotation.RequestParam;
import io.swagger.v3.oas.annotations.Parameter;
import com.tracepcap.analysis.spi.HostClassificationLookup;
import com.tracepcap.analysis.spi.IpMacObservationLookup;
import com.tracepcap.analysis.spi.LinkAnnouncementLookup;
import com.tracepcap.analysis.spi.WindowsLogonLookup;
import com.tracepcap.hostclassification.dto.LinkAnnouncementResponse;
import com.tracepcap.hostclassification.dto.WindowsLogonResponse;
import com.tracepcap.hostclassification.dto.HostClassificationResponse;
import com.tracepcap.hostclassification.dto.IpMacObservationsResponse;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/files")
@RequiredArgsConstructor
@Tag(name = "Host Classifications", description = "Per-file device-type classifications for hosts")
public class HostClassificationsController {

  private final HostClassificationLookup hostClassificationLookup;
  private final IpMacObservationLookup ipMacObservationLookup;
  private final WindowsLogonLookup windowsLogonLookup;
  private final LinkAnnouncementLookup linkAnnouncementLookup;
  private final com.tracepcap.analysis.spi.ServiceAnnouncementLookup serviceAnnouncementLookup;

  /**
   * Every Windows account seen on one host, oldest first (#812). A host can have several over one
   * capture (a shift change, a shared PC, a remote admin), so this is a timeline rather than one
   * answer. Empty when none were seen.
   */
  @GetMapping("/{fileId}/hosts/{ip}/windows-logons")
  @Operation(summary = "Windows accounts seen on a host, with when (login timeline)")
  public ResponseEntity<List<WindowsLogonResponse>> getWindowsLogons(
      @PathVariable UUID fileId, @PathVariable String ip) {
    return ResponseEntity.ok(
        windowsLogonLookup.logonsFor(fileId, ip).stream()
            .map(
                l ->
                    WindowsLogonResponse.builder()
                        .username(l.username())
                        .evidence(l.evidence())
                        .directoryEntry(l.directoryEntry())
                        .folder(l.folder())
                        .folderKind(l.folderKind())
                        .domain(l.domain())
                        .firstSeen(l.firstSeen())
                        .lastSeen(l.lastSeen())
                        .seenCount(l.seenCount())
                        .candidateOnly(l.candidateOnly())
                        .build())
            .toList());
  }

  /** What a device advertised it is over mDNS, SSDP and WS-Discovery (#1458, #343, #1460). */
  @GetMapping("/{fileId}/hosts/{ip}/service-announcements")
  @Operation(
      summary = "What a device announced it is over mDNS / DNS-SD, SSDP, WS-Discovery, NetBIOS, SNMP, OSPF and EIGRP",
      description = "One entry per protocol (#1458, #343, #1460): the kind of device its services say it is"
          + " (Printer, Camera, Media device, ...), the model and name it gives, the services it announced,"
          + " and its TXT keys, SSDP headers or ONVIF scopes. Reported by the device, unchecked.")
  public ResponseEntity<List<com.tracepcap.analysis.spi.ServiceAnnouncementLookup.ServiceAnnouncement>> getServiceAnnouncements(
      @PathVariable UUID fileId, @PathVariable String ip) {
    return ResponseEntity.ok(serviceAnnouncementLookup.announcementsFor(fileId, ip));
  }

  /**
   * What the network device on a host said about itself over LLDP or CDP (#1459): its configured
   * name, model and software, port, native VLAN and what it is. Empty when it announced nothing.
   */
  @GetMapping("/{fileId}/hosts/{ip}/link-announcements")
  @Operation(summary = "What a network device announced about itself over LLDP/CDP")
  public ResponseEntity<List<LinkAnnouncementResponse>> getLinkAnnouncements(
      @PathVariable UUID fileId, @PathVariable String ip) {
    return ResponseEntity.ok(
        linkAnnouncementLookup.announcementsFor(fileId, ip).stream()
            .map(
                a ->
                    LinkAnnouncementResponse.builder()
                        .protocol(a.protocol())
                        .matchedBy(a.matchedBy())
                        .mac(a.mac())
                        .systemName(a.systemName())
                        .description(a.description())
                        .platform(a.platform())
                        .software(a.software())
                        .portId(a.portId())
                        .portDescription(a.portDescription())
                        .managementAddresses(a.managementAddresses())
                        .nativeVlan(a.nativeVlan())
                        .capabilities(a.capabilities())
                        .firstSeen(a.firstSeen())
                        .lastSeen(a.lastSeen())
                        .seenCount(a.seenCount())
                        .stpRoot(a.stpRoot())
                        .build())
            .toList());
  }

  /** Returns the device-type classification for every unique host in the given PCAP file. */
  @GetMapping("/{fileId}/host-classifications")
  @Operation(summary = "List device-type classifications for all hosts in a file")
  public ResponseEntity<List<HostClassificationResponse>> getHostClassifications(
      @PathVariable UUID fileId) {
    List<HostClassificationResponse> response =
        hostClassificationLookup.hostFacts(fileId).stream()
            .map(
                h ->
                    HostClassificationResponse.builder()
                        .ip(h.ip())
                        .mac(h.mac())
                        .manufacturer(h.manufacturer())
                        .hostname(h.hostname())
                        .hostnameSource(h.hostnameSource())
                        .loggedInUser(h.loggedInUser())
                        .loggedInUserSource(h.loggedInUserSource())
                        .loggedInUserRealName(h.loggedInUserRealName())
                        .loggedInUserCount(h.loggedInUserCount())
                        .ttl(h.ttl())
                        .ttls(h.ttls())
                        .addressKind(h.addressKind())
                        .identityWarning(h.identityWarning())
                        .deviceType(h.deviceType())
                        .confidence(h.confidence())
                        .serviceRoles(h.serviceRoles())
                        .build())
            .toList();
    return ResponseEntity.ok(response);
  }

  /**
   * All distinct MACs observed per IP in a file (#461). Most IPs have one; more than one means two
   * devices claimed the same IP in this capture (overlapping networks / ARP conflict).
   */
  @GetMapping("/{fileId}/ip-mac-observations")
  @Operation(
      summary = "List distinct source MACs observed per IP in a file",
      description =
          "Every IP in the file by default. ip= narrows to that IP (the MACs that claimed it);"
              + " mac= narrows to the IPs that MAC claimed, each with all its MACs. If both are"
              + " given, ip wins.")
  public ResponseEntity<List<IpMacObservationsResponse>> getIpMacObservations(
      @PathVariable UUID fileId,
      @Parameter(description = "Only this IP") @RequestParam(required = false) String ip,
      @Parameter(description = "Only the IPs this MAC claimed (case-insensitive)")
          @RequestParam(required = false)
          String mac) {
    var observations =
        ip != null && !ip.isBlank()
            ? ipMacObservationLookup.ipMacObservationsForIp(fileId, ip.trim())
            : mac != null && !mac.isBlank()
                ? ipMacObservationLookup.ipMacObservationsForMac(fileId, mac.trim())
                : ipMacObservationLookup.ipMacObservations(fileId);
    List<IpMacObservationsResponse> response =
        observations.stream()
            .map(o -> IpMacObservationsResponse.builder().ip(o.ip()).macs(o.macs()).build())
            .toList();
    return ResponseEntity.ok(response);
  }
}
