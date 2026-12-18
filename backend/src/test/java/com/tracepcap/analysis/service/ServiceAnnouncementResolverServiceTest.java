package com.tracepcap.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.tracepcap.analysis.service.ServiceAnnouncementResolverService.Announcement;
import java.io.File;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** What devices announce over mDNS, SSDP and WS-Discovery (#1458, #343, #1460). */
class ServiceAnnouncementResolverServiceTest {

  private static boolean tshark() {
    try {
      return new ProcessBuilder("tshark", "--version").start().waitFor() == 0;
    } catch (Exception e) {
      return false;
    }
  }

  private static Announcement of(List<Announcement> all, String ip) {
    return all.stream().filter(a -> a.ip().equals(ip)).findFirst().orElse(null);
  }

  /** service-announcements.pcap (see its .gen.py): four devices announce, a laptop only asks. */
  @Test
  void eachDeviceSaysWhatItIs_andAClientsQueryIsNotAnAnnouncement() {
    assumeTrue(tshark(), "tshark not installed");
    var all = new ServiceAnnouncementResolverService().resolve(new File("src/test/resources/fixtures/service-announcements.pcap"));
    assertThat(all).extracting(Announcement::ip).containsExactlyInAnyOrder("10.0.0.40", "10.0.0.50", "10.0.0.60", "10.0.0.70");

    var cast = of(all, "10.0.0.40");
    assertThat(cast.protocol()).isEqualTo("mDNS");
    assertThat(cast.kind()).isEqualTo("Media device");
    assertThat(cast.model()).isEqualTo("Chromecast Ultra");
    assertThat(cast.name()).isEqualTo("Living Room TV");
    assertThat(cast.services()).contains("_googlecast._tcp");

    var printer = of(all, "10.0.0.50");
    assertThat(printer.kind()).isEqualTo("Printer");
    assertThat(printer.model()).isEqualTo("HP LaserJet 400 M401dne");
    assertThat(printer.name()).isEqualTo("Office Printer");

    var tv = of(all, "10.0.0.60");
    assertThat(tv.protocol()).isEqualTo("SSDP");
    assertThat(tv.kind()).isEqualTo("Media device");
    assertThat(tv.details()).containsEntry("server", "Linux/4.9 UPnP/1.0 Samsung-TV/1.0")
        .containsEntry("location", "http://10.0.0.60:49152/description.xml");

    var camera = of(all, "10.0.0.70");
    assertThat(camera.protocol()).isEqualTo("WS-Discovery");
    assertThat(camera.kind()).isEqualTo("Camera");
    assertThat(camera.model()).isEqualTo("DS-2CD2042WD");
    assertThat(camera.name()).isEqualTo("HIKVISION");
  }

  @Test
  void anMSearchAndAProbeAreNotAnnouncements() {
    assertThat(ServiceAnnouncementResolverService.ssdpHeaders("M-SEARCH * HTTP/1.1\r\nST: ssdp:all\r\n\r\n")).isNull();
    assertThat(ServiceAnnouncementResolverService.wsDiscovery(
        "<s:Envelope><s:Header><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action></s:Header></s:Envelope>"))
        .isNull();
  }

  @Test
  void votes_aPrinterIot_aComputerLower_andFileSharingNone() {
    var votes = ServiceAnnouncementResolverService.deviceVotes(List.of(
        new Announcement("10.0.0.50", "mDNS", "Printer", "HP LaserJet", null, List.of("_ipp._tcp"), Map.of(), 2),
        new Announcement("10.0.0.80", "WS-Discovery", "Computer", null, null, List.of("pub:Computer"), Map.of(), 1),
        new Announcement("10.0.0.90", "mDNS", "File sharing", null, null, List.of("_smb._tcp"), Map.of(), 1)));
    assertThat(votes).containsOnlyKeys("10.0.0.50", "10.0.0.80");
    assertThat(votes.get("10.0.0.50").get(0).deviceType()).isEqualTo("IOT");
    assertThat(votes.get("10.0.0.80").get(0).weight()).isEqualTo(20);
  }

  private static String[] mdns(String ip, String ptr, String names, String txt, String a) {
    String R = ServiceAnnouncementResolverService.AGGREGATOR;
    return row(ip, "5353", "5353", "True", ptr, names.replace(";", R), txt.replace(";", R), "", a, "");
  }

  /** A row as the pass reads it: the given leading fields, the rest empty. */
  private static String[] row(String... leading) {
    String[] r = new String[ServiceAnnouncementResolverService.FIELDS.length];
    java.util.Arrays.fill(r, "");
    System.arraycopy(leading, 0, r, 0, leading.length);
    return r;
  }

  @Test
  void aSleepProxyAnsweringForAnotherDeviceIsNotCreditedWithIt() {
    var byHost = new java.util.LinkedHashMap<String, ServiceAnnouncementResolverService.Builder>();
    // The Apple TV (10.0.0.5) answers for a sleeping iPhone at 10.0.0.77.
    ServiceAnnouncementResolverService.accept(mdns("10.0.0.5", "Phone._apple-mobdev2._tcp.local", "", "", "10.0.0.77"), byHost);
    assertThat(byHost).isEmpty();
    // Its own record, with its own address, counts.
    ServiceAnnouncementResolverService.accept(mdns("10.0.0.5", "Den._airplay._tcp.local", "", "model=AppleTV6,2", "10.0.0.5"), byHost);
    assertThat(byHost).hasSize(1);
  }

  @Test
  void theServiceEnumerationIsNotAService_andControlCharactersAreDropped() {
    var byHost = new java.util.LinkedHashMap<String, ServiceAnnouncementResolverService.Builder>();
    ServiceAnnouncementResolverService.accept(mdns("10.0.0.40", "_googlecast._tcp.local",
        "_services._dns-sd._udp.local;TV._googlecast._tcp.local", "md=Chromecast\u0000", ""), byHost);
    var a = byHost.values().iterator().next().build();
    assertThat(a.services()).containsExactly("_googlecast._tcp");
    assertThat(a.model()).isEqualTo("Chromecast");
  }

  @Test
  void aDevicesKindDoesntDependOnWhichServiceCameFirst() {
    var first = new java.util.LinkedHashSet<>(List.of("_smb._tcp", "_airplay._tcp"));
    var second = new java.util.LinkedHashSet<>(List.of("_airplay._tcp", "_smb._tcp"));
    assertThat(ServiceAnnouncementResolverService.kind("mDNS", first)).isEqualTo("Media device");
    assertThat(ServiceAnnouncementResolverService.kind("mDNS", second)).isEqualTo("Media device");
  }

  @Test
  void oneVotePerHostAndType_soThreeProtocolsDontOutweighLldp() {
    var votes = ServiceAnnouncementResolverService.deviceVotes(List.of(
        new Announcement("10.0.0.60", "mDNS", "Media device", "TV", null, List.of(), Map.of(), 1),
        new Announcement("10.0.0.60", "SSDP", "Media device", null, null, List.of(), Map.of(), 1),
        new Announcement("10.0.0.60", "WS-Discovery", "Media device", null, null, List.of(), Map.of(), 1)));
    assertThat(votes.get("10.0.0.60")).singleElement().satisfies(v -> assertThat(v.weight()).isEqualTo(40));
  }

  @Test
  void anSsdpReplyFromAnotherPortStillCounts() {
    var byHost = new java.util.LinkedHashMap<String, ServiceAnnouncementResolverService.Builder>();
    String reply = "HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:MediaRenderer:1\r\nUSN: uuid:1\r\n\r\n";
    StringBuilder hex = new StringBuilder();
    for (byte b : reply.getBytes()) hex.append(String.format("%02x", b));
    ServiceAnnouncementResolverService.accept(row("10.0.0.60", "42133", "51000", "", "", "", "", hex.toString()), byHost);
    assertThat(byHost.values().iterator().next().build().kind()).isEqualTo("Media device");
  }

  /** host-announcements.pcap (see its .gen.py): NetBIOS browser announcements and SNMP (#1461, #1462). */
  @Test
  void windowsHostsSayTheirVersionAndRoles_andAnSnmpAgentItsDescription() {
    assumeTrue(tshark(), "tshark not installed");
    var all = new ServiceAnnouncementResolverService().resolve(new File("src/test/resources/fixtures/host-announcements.pcap"));

    var desktop = of(all, "10.0.0.21");
    assertThat(desktop.protocol()).isEqualTo("NetBIOS");
    assertThat(desktop.kind()).isEqualTo("Computer");
    assertThat(desktop.name()).isEqualTo("DESKTOP-ALICE");
    assertThat(desktop.model()).isEqualTo("Windows 10 or 11 / Server 2016 or later");

    var dc = of(all, "10.0.0.2");
    assertThat(dc.kind()).isEqualTo("Domain controller");
    assertThat(dc.services()).contains("Domain controller", "Master browser");

    var nas = of(all, "10.0.0.30");
    assertThat(nas.kind()).isEqualTo("File sharing");
    assertThat(nas.model()).startsWith("Samba");

    var sw = of(all, "10.0.0.254");
    assertThat(sw.protocol()).isEqualTo("SNMP");
    assertThat(sw.kind()).isEqualTo("Network device");
    assertThat(sw.name()).isEqualTo("core-sw-1");
    assertThat(sw.model()).startsWith("Cisco IOS Software, C2960");
    assertThat(sw.details()).containsEntry("syslocation", "Server room, rack 2")
        .containsEntry("set-requests", "1")
        .containsEntry("community", "a default community (public), in clear text");
    // The manager asked; it isn't credited with anything, nor is a host that never answered.
    assertThat(of(all, "10.0.0.5")).isNull();
    assertThat(of(all, "10.0.0.77")).isNull();
  }

  @Test
  void aDomainControllerVotesServer_andANetworkDeviceRouter() {
    var votes = ServiceAnnouncementResolverService.deviceVotes(List.of(
        new Announcement("10.0.0.2", "NetBIOS", "Domain controller", null, "DC01", List.of(), Map.of(), 1),
        new Announcement("10.0.0.254", "SNMP", "Network device", null, null, List.of(), Map.of(), 1)));
    assertThat(votes.get("10.0.0.2").get(0).deviceType()).isEqualTo("SERVER");
    assertThat(votes.get("10.0.0.254").get(0).deviceType()).isEqualTo("ROUTER");
  }

  @Test
  void aDefaultCommunityOutranksACustomOne_whateverTheOrder() {
    var b = new ServiceAnnouncementResolverService.Builder("10.0.0.254", "SNMP");
    ServiceAnnouncementResolverService.noteCommunity(b, "a community string, in clear text (v1/v2c)");
    ServiceAnnouncementResolverService.noteCommunity(b, "a default community (public), in clear text");
    ServiceAnnouncementResolverService.noteCommunity(b, "a community string, in clear text (v1/v2c)");
    assertThat(b.details).containsEntry("community", "a default community (public), in clear text");
  }

  @Test
  void aUpsIsAWord_notPartOfOne() {
    assertThat(ServiceAnnouncementResolverService.kind("SNMP", Set.of(), Map.of("sysdescr", "Backups appliance 3.2"))).isNull();
    assertThat(ServiceAnnouncementResolverService.kind("SNMP", Set.of(), Map.of("sysdescr", "APC Web/SNMP Management Card, UPS"))).isEqualTo("UPS");
  }

  /** infra-hellos.pcap (see its .gen.py): routers' OSPF and EIGRP hellos (#1463). */
  @Test
  void routersAnnouncingThemselvesInRoutingHellosAreRouters() {
    assumeTrue(tshark(), "tshark not installed");
    var all = new ServiceAnnouncementResolverService().resolve(new File("src/test/resources/fixtures/infra-hellos.pcap"));
    var ospf = of(all, "10.0.0.1");
    assertThat(ospf.protocol()).isEqualTo("OSPF");
    assertThat(ospf.kind()).isEqualTo("Router");
    assertThat(ospf.details()).containsEntry("router-id", "1.1.1.1");
    assertThat(ospf.services()).containsExactly("OSPF area 0.0.0.0");
    var eigrp = of(all, "10.0.0.3");
    assertThat(eigrp.protocol()).isEqualTo("EIGRP");
    assertThat(eigrp.services()).containsExactly("EIGRP AS 100");
    assertThat(ServiceAnnouncementResolverService.deviceVotes(all).get("10.0.0.1").get(0).deviceType()).isEqualTo("ROUTER");
  }

  @Test
  void anIpv6RoutersLinkLocalHelloIsNoAnnouncement() {
    var byHost = new java.util.LinkedHashMap<String, ServiceAnnouncementResolverService.Builder>();
    String[] r = row("fe80::1");
    r[21] = "1";
    r[22] = "1.1.1.1";
    ServiceAnnouncementResolverService.accept(r, byHost);
    assertThat(byHost).isEmpty();
  }

  private static String hex(String s) {
    return java.util.HexFormat.of().formatHex(s.getBytes(java.nio.charset.StandardCharsets.UTF_8));
  }

  /**
   * A system-group answer holds sysObjectID and sysUpTime beside sysDescr and sysName (#1462).
   * tshark lists only the string values, so the names have to be lined up without the others:
   * before, nothing in such an answer was read.
   */
  @Test
  void aSystemGroupAnswer_readsItsStrings_andSysObjectIdNamesTheVendor() {
    String R = ServiceAnnouncementResolverService.AGGREGATOR;
    String[] f = row("10.0.0.254", "161", "50161");
    f[16] = "2";
    f[17] = String.join(R, "1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.2.0", "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.5.0");
    f[18] = String.join(R, hex("Cisco IOS Software, C2960 Software, Version 15.0(2)SE11"), hex("core-sw-1"));
    f[19] = "public";
    f[20] = "10.0.0.9";
    f[26] = "1.3.6.1.4.1.9.1.1208";
    var byHost = new java.util.LinkedHashMap<String, ServiceAnnouncementResolverService.Builder>();
    ServiceAnnouncementResolverService.accept(f, byHost);
    var a = ServiceAnnouncementResolverService.finish(byHost).get(0);
    assertThat(a.details()).containsEntry("sysdescr", "Cisco IOS Software, C2960 Software, Version 15.0(2)SE11")
        .containsEntry("sysname", "core-sw-1")
        .containsEntry("sysobjectid", "1.3.6.1.4.1.9.1.1208")
        .containsEntry("vendor", "Cisco");
  }

  @Test
  void aSysObjectIdOutsideTheEnterpriseTree_orOfAnUnknownVendor_namesNone() {
    assertThat(ServiceAnnouncementResolverService.snmpVendor("1.3.6.1.4.1.14988.1")).isEqualTo("MikroTik");
    assertThat(ServiceAnnouncementResolverService.snmpVendor("1.3.6.1.4.1.999999.1")).isNull();
    assertThat(ServiceAnnouncementResolverService.snmpVendor("1.3.6.1.2.1.1")).isNull();
    assertThat(ServiceAnnouncementResolverService.snmpVendor(null)).isNull();
  }

  /** The real tshark pass over snmp-communities.pcap (see its .gen.py). */
  @Test
  void readsTheSnmpFixture() throws Exception {
    assumeTrue(new ProcessBuilder("tshark", "-v").start().waitFor() == 0, "tshark not installed");
    var all = new ServiceAnnouncementResolverService().resolve(new File("src/test/resources/fixtures/snmp-communities.pcap"));
    var sw = all.stream().filter(a -> a.ip().equals("10.0.0.254") && a.protocol().equals("SNMP")).findFirst().orElseThrow();
    assertThat(sw.details()).containsEntry("sysname", "core-sw-1").containsEntry("vendor", "Cisco")
        .containsEntry("set-requests", "1");
    assertThat(sw.details().get("community")).startsWith("a default community");
    assertThat(all).as("the printer never answered: no entry").noneMatch(a -> a.ip().equals("10.0.0.60"));
  }
}
