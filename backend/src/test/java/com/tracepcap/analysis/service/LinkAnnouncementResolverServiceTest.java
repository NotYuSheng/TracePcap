package com.tracepcap.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.tracepcap.analysis.entity.IpOccupancyEntity;
import com.tracepcap.analysis.entity.LinkAnnouncementEntity;
import com.tracepcap.analysis.service.LinkAnnouncementResolverService.Announcement;
import com.tracepcap.analysis.service.LinkAnnouncementResolverService.Placed;
import com.tracepcap.analysis.spi.ClassificationHint;
import java.io.File;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/** Network devices naming themselves over LLDP and CDP (#1459). */
class LinkAnnouncementResolverServiceTest {

  private static Map<String, Announcement> byName(List<Announcement> found) {
    return found.stream()
        .filter(a -> a.systemName() != null)
        .collect(Collectors.toMap(a -> a.protocol() + " " + a.systemName(), a -> a));
  }

  /** The real tshark pass over sample-files/gen_lldp_cdp.py's capture: field names are right. */
  @Test
  void readsEveryDeviceInTheSampleCapture() throws Exception {
    assumeTrue(new ProcessBuilder("tshark", "-v").start().waitFor() == 0, "tshark not installed");
    List<Announcement> found =
        new LinkAnnouncementResolverService().resolve(new File("src/test/resources/fixtures/lldp-cdp.pcap"));
    Map<String, Announcement> by = byName(found);
    assertThat(by).containsOnlyKeys(
        "CDP core-sw1.office.example", "LLDP ap-lobby", "LLDP SEP00112233AABB",
        "CDP SEP00112233AABB", "LLDP edge-sw7", "LLDP files01");

    Announcement sw = by.get("CDP core-sw1.office.example");
    assertThat(sw.platform()).isEqualTo("cisco C9300-24P");
    assertThat(sw.software()).isEqualTo("Cisco IOS XE Software, Version 17.09.04a");
    assertThat(sw.portId()).isEqualTo("GigabitEthernet1/0/24");
    assertThat(sw.managementAddresses()).containsExactly("10.20.0.2");
    assertThat(sw.nativeVlan()).isEqualTo(10);
    assertThat(sw.capabilities()).containsExactly("bridge", "router");
    assertThat(sw.count()).isEqualTo(20);
    assertThat(sw.firstSeen()).isBefore(sw.lastSeen());

    Announcement ap = by.get("LLDP ap-lobby");
    assertThat(ap.description()).isEqualTo("ArubaOS (MODEL: 515), Version 8.10.0.6");
    assertThat(ap.portDescription()).isEqualTo("bond0");
    assertThat(ap.capabilities()).containsExactly("access-point", "bridge");
    assertThat(ap.managementAddresses()).containsExactly("10.20.0.31");

    assertThat(by.get("LLDP SEP00112233AABB").capabilities()).containsExactly("bridge", "phone");
    assertThat(by.get("LLDP edge-sw7").managementAddresses()).isEmpty();
    assertThat(by.get("LLDP files01").capabilities()).containsExactly("station-only");
  }

  private static Announcement announcement(
      String protocol, String mac, String name, List<String> mgmt, Set<String> caps) {
    return new Announcement(protocol, mac, null, name, null, null, null, "Gi1/0/1", null, mgmt, null,
        caps, null, null, 1);
  }

  @Test
  void aManagementAddressPlacesItOtherwiseTheSendingMac() {
    Announcement managed = announcement("CDP", "00:1b:54:aa:00:02", "core-sw1", List.of("10.20.0.2"), Set.of("bridge"));
    Announcement byMac = announcement("LLDP", "00:1b:54:aa:00:07", "edge-sw7", List.of(), Set.of("bridge"));
    Announcement nowhere = announcement("LLDP", "00:1b:54:aa:00:99", "ghost", List.of("10.9.9.9"), Set.of("bridge"));
    List<Placed> placed =
        LinkAnnouncementResolverService.place(
            List.of(managed, byMac, nowhere),
            // The MAC-only node its non-IP frames make isn't a host to name.
            Set.of("10.20.0.2", "10.20.0.7", "00:1b:54:aa:00:07"),
            Map.of("10.20.0.2", "00:1b:54:aa:00:ff", "10.20.0.7", "00-1B-54-AA-00-07",
                "00:1b:54:aa:00:07", "00:1b:54:aa:00:07"),
            com.tracepcap.common.net.LocalityRules.RFC_ONLY);
    assertThat(placed)
        .extracting(Placed::ip, Placed::matchedBy)
        .containsExactly(
            org.assertj.core.groups.Tuple.tuple("10.20.0.2", LinkAnnouncementResolverService.MATCHED_BY_MANAGEMENT),
            org.assertj.core.groups.Tuple.tuple("10.20.0.7", LinkAnnouncementResolverService.MATCHED_BY_MAC),
            // A management address that isn't a host in the capture places it nowhere; still kept.
            org.assertj.core.groups.Tuple.tuple(null, null));
  }

  @Test
  void theMacMatchSkipsAddressesBeyondTheRouter() {
    // A router with no management address; two internet servers were seen with its MAC.
    Announcement router = announcement("LLDP", "00:1b:54:aa:00:01", "branch-rtr1", List.of(), Set.of("router"));
    List<Placed> placed =
        LinkAnnouncementResolverService.place(
            List.of(router),
            Set.of("10.0.0.1", "8.8.8.8", "142.250.4.1"),
            Map.of("10.0.0.1", "00:1b:54:aa:00:01", "8.8.8.8", "00:1b:54:aa:00:01",
                "142.250.4.1", "00:1b:54:aa:00:01"),
            com.tracepcap.common.net.LocalityRules.RFC_ONLY);
    assertThat(placed).extracting(Placed::ip).containsExactly("10.0.0.1");
  }

  @Test
  void aNameThatNamesNoHostIsNoClaim() {
    List<Placed> placed = java.util.stream.Stream.of("10.20.0.31", "ac:23:3f:00:00:01", "Lobby AP 2nd floor", "localhost")
        .map(n -> new Placed("10.20.0.31", "management-address",
            announcement("LLDP", "20:4c:03:aa:00:31", n, List.of(), Set.of())))
        .toList();
    assertThat(LinkAnnouncementResolverService.hostnameClaims(placed)).isEmpty();
  }

  @Test
  void aLinuxHostsBridgeAndRouterFlagsWeighLittle() {
    Announcement docker = new Announcement("LLDP", "02:00:00:00:00:05", null, "build01",
        "Ubuntu 24.04 LTS Linux 6.8.0-45-generic", null, null, "eth0", null, List.of(), null,
        new java.util.TreeSet<>(Set.of("bridge", "router")), null, null, 1);
    Announcement cumulus = new Announcement("LLDP", "02:00:00:00:00:06", null, "leaf1",
        "Cumulus Linux version 5.4 running on Mellanox", null, null, "swp1", null, List.of(), null,
        Set.of("bridge"), null, null, 1);
    var votes = LinkAnnouncementResolverService.deviceVotes(List.of(
        new Placed("10.0.0.5", "mac", docker), new Placed("10.0.0.6", "mac", cumulus)));
    assertThat(votes.get("10.0.0.5")).singleElement().satisfies(v -> {
      assertThat(v.deviceType()).isEqualTo("ROUTER");
      assertThat(v.weight()).isEqualTo(LinkAnnouncementResolverService.LINUX_FLAGS_WEIGHT);
    });
    // A network OS built on Linux is a switch.
    assertThat(votes.get("10.0.0.6")).singleElement()
        .satisfies(v -> assertThat(v.weight()).isEqualTo(LinkAnnouncementResolverService.VOTE_WEIGHT));
    // Station-only alongside other flags: an end host.
    assertThat(LinkAnnouncementResolverService.deviceType(Set.of("bridge", "station-only"))).isNull();
  }

  /** A CDP row: eth.src, time, then the CDP fields; capability flags at 24-28, protocol at 29. */
  private static String[] cdpRow(String time, String router, String sw) {
    String[] f = new String[LinkAnnouncementResolverService.FIELDS.length];
    java.util.Arrays.fill(f, "");
    f[0] = "00:1b:54:aa:00:02";
    f[1] = time;
    f[3] = "core-sw1";
    f[24] = router;
    f[25] = sw;
    f[26] = "False";
    f[27] = "False";
    f[28] = "False";
    f[29] = "CDP";
    return f;
  }

  @Test
  void aCdpDeviceThatStopsClaimingCapabilitiesLosesThem() {
    Map<String, LinkAnnouncementResolverService.Builder> by = new java.util.LinkedHashMap<>();
    LinkAnnouncementResolverService.parseRow(cdpRow("1764000000", "True", "True"), by);
    LinkAnnouncementResolverService.parseRow(cdpRow("1764000030", "False", "False"), by);
    assertThat(by.values().iterator().next().build().capabilities()).isEmpty();
  }

  @Test
  void theSystemNameIsAHostnameClaimFromItsProtocol() {
    List<Placed> placed = List.of(
        new Placed("10.20.0.2", "management-address",
            announcement("CDP", "00:1b:54:aa:00:02", "core-sw1", List.of(), Set.of())),
        new Placed("10.20.0.31", "management-address",
            announcement("LLDP", "20:4c:03:aa:00:31", "ap-lobby", List.of(), Set.of())),
        new Placed(null, null, announcement("LLDP", "02:00:00:00:00:01", "nobody", List.of(), Set.of())));
    assertThat(LinkAnnouncementResolverService.hostnameClaims(placed))
        .containsExactly(
            new HostnameResolverService.Claim("10.20.0.2", "core-sw1", HostnameResolverService.SOURCE_CDP),
            new HostnameResolverService.Claim("10.20.0.31", "ap-lobby", HostnameResolverService.SOURCE_LLDP));
  }

  @Test
  void aPhoneVotesIotEvenThoughItBridgesInfrastructureVotesRouterAStationNothing() {
    assertThat(LinkAnnouncementResolverService.deviceType(Set.of("bridge", "phone"))).isEqualTo("IOT");
    assertThat(LinkAnnouncementResolverService.deviceType(Set.of("bridge"))).isEqualTo("ROUTER");
    assertThat(LinkAnnouncementResolverService.deviceType(Set.of("access-point", "bridge"))).isEqualTo("ROUTER");
    assertThat(LinkAnnouncementResolverService.deviceType(Set.of("router"))).isEqualTo("ROUTER");
    assertThat(LinkAnnouncementResolverService.deviceType(Set.of("station-only"))).isNull();
    assertThat(LinkAnnouncementResolverService.deviceType(Set.of())).isNull();

    Map<String, List<ClassificationHint>> votes = LinkAnnouncementResolverService.deviceVotes(List.of(
        new Placed("10.20.0.2", "management-address",
            announcement("CDP", "00:1b:54:aa:00:02", "core-sw1", List.of(), new java.util.TreeSet<>(Set.of("router", "bridge")))),
        new Placed("10.20.40.30", "management-address",
            announcement("LLDP", "02:00:00:00:40:30", "files01", List.of(), Set.of("station-only")))));
    assertThat(votes).containsOnlyKeys("10.20.0.2");
    assertThat(votes.get("10.20.0.2"))
        .containsExactly(new ClassificationHint("CDP \"core-sw1\" announces bridge, router", "ROUTER", 60));
  }

  @Test
  void onAReusedAddressOnlyTheAnnouncingDeviceGetsTheVote() {
    LinkAnnouncementEntity phone = LinkAnnouncementEntity.builder()
        .protocol("LLDP").mac("00:11:22:33:aa:bb").systemName("SEP00112233AABB")
        .capabilities("bridge,phone").matchedBy("mac").seenCount(3).build();
    IpOccupancyEntity thePhone = IpOccupancyEntity.builder().mac("00:11:22:33:AA:BB").build();
    IpOccupancyEntity aLaptop = IpOccupancyEntity.builder().mac("aa:aa:aa:aa:aa:aa").build();
    assertThat(OccupancyClassificationService.announcedVotes("10.0.0.5", thePhone, List.of(phone), false))
        .containsKey("10.0.0.5");
    assertThat(OccupancyClassificationService.announcedVotes("10.0.0.5", aLaptop, List.of(phone), false))
        .isEmpty();
    // One device on the address: it's that device's, whatever MAC the occupancy recorded.
    assertThat(OccupancyClassificationService.announcedVotes("10.0.0.5", aLaptop, List.of(phone), true))
        .containsKey("10.0.0.5");

    // Placed by the address it gave, from a port's MAC: the device on the address when it last said so.
    java.time.LocalDateTime noon = java.time.LocalDateTime.of(2026, 1, 1, 12, 0);
    LinkAnnouncementEntity sw = LinkAnnouncementEntity.builder()
        .protocol("CDP").mac("00:1b:54:aa:00:99").systemName("core-sw1").capabilities("bridge,router")
        .matchedBy("management-address").lastSeen(noon).seenCount(5).build();
    IpOccupancyEntity before = IpOccupancyEntity.builder().mac("00:1b:54:aa:00:02").endsAt(noon.minusHours(1)).build();
    IpOccupancyEntity during = IpOccupancyEntity.builder().mac("00:1b:54:aa:00:03").startsAt(noon.minusHours(1)).build();
    assertThat(OccupancyClassificationService.announcedVotes("10.20.0.2", before, List.of(sw), false)).isEmpty();
    assertThat(OccupancyClassificationService.announcedVotes("10.20.0.2", during, List.of(sw), false))
        .containsKey("10.20.0.2");
  }

  @Test
  void aConfiguredNameOutranksNetbiosButNotDhcp() {
    HostnameAdjudicator adjudicator = new HostnameAdjudicator();
    var claims = List.of(
        new HostnameResolverService.Claim("10.0.0.2", "SWITCH-NB", HostnameResolverService.SOURCE_NBNS),
        new HostnameResolverService.Claim("10.0.0.2", "core-sw1", HostnameResolverService.SOURCE_CDP),
        new HostnameResolverService.Claim("10.0.0.3", "ap-lobby", HostnameResolverService.SOURCE_LLDP),
        new HostnameResolverService.Claim("10.0.0.3", "ap-dhcp-name", HostnameResolverService.SOURCE_DHCP));
    var winners = adjudicator.adjudicate(claims);
    assertThat(winners.get("10.0.0.2").hostname()).isEqualTo("core-sw1");
    assertThat(winners.get("10.0.0.3").hostname()).isEqualTo("ap-dhcp-name");
  }

  /** A BPDU row as the backend's tshark 3.6 prints it for spanning-tree.pcap (see its .gen.py). */
  private static String[] bpdu(String src, String rootPrio, String rootExt, String rootMac, String bridgePrio,
      String bridgeExt, String bridgeMac, String port, String vlan, String cost) {
    String[] f = new String[LinkAnnouncementResolverService.FIELDS.length];
    java.util.Arrays.fill(f, "");
    f[0] = src;
    f[1] = "1730000000.0";
    f[29] = "STP";
    f[30] = rootPrio;
    f[31] = rootExt;
    f[32] = rootMac;
    f[33] = bridgePrio;
    f[34] = bridgeExt;
    f[35] = bridgeMac;
    f[36] = port;
    f[37] = vlan;
    f[38] = cost;
    return f;
  }

  @Test
  void aBpdu_namesTheRootBridge_andTheRootSaysItIsTheRoot() {
    Map<String, LinkAnnouncementResolverService.Builder> by = new java.util.LinkedHashMap<>();
    String core = "00:1a:2b:00:00:01", access = "00:1a:2b:00:00:02";
    LinkAnnouncementResolverService.parseRow(bpdu(core, "4096", "0", core, "4096", "0", core, "0x8001", "", "0"), by);
    LinkAnnouncementResolverService.parseRow(bpdu(access, "4096", "0", core, "32768", "0", access, "0x8018", "", "4"), by);
    LinkAnnouncementResolverService.parseRow(bpdu(access, "4096", "0", core, "32768", "0", access, "0x8018", "", "4"), by);
    List<Announcement> found = by.values().stream().map(LinkAnnouncementResolverService.Builder::build).toList();
    assertThat(found).hasSize(2).allSatisfy(a -> {
      assertThat(a.protocol()).isEqualTo("STP");
      assertThat(a.stpRoot()).isEqualTo("4096/0/" + core);
      assertThat(a.capabilities()).containsExactly("bridge");
      assertThat(a.nativeVlan()).isNull();
    });
    assertThat(found.get(0).description()).isEqualTo("STP: this bridge (4096/0/" + core + ") is the root");
    assertThat(found.get(1).description())
        .isEqualTo("STP: root bridge 4096/0/" + core + ", root path cost 4, this bridge 32768/0/" + access);
    assertThat(found.get(1).count()).isEqualTo(2);
    assertThat(found.get(1).portId()).isEqualTo("0x8018");
    assertThat(found.get(1).chassisId()).isEqualTo(access);
  }

  @Test
  void perVlanSpanningTree_keepsEachVlansRootApart() {
    // One switch, two VLANs, two roots: merging them would let one VLAN's root overwrite the other.
    Map<String, LinkAnnouncementResolverService.Builder> by = new java.util.LinkedHashMap<>();
    String core = "00:1a:2b:00:00:01", access = "00:1a:2b:00:00:02";
    LinkAnnouncementResolverService.parseRow(bpdu(access, "32768", "10", core, "32768", "10", access, "0x8018", "10", "4"), by);
    LinkAnnouncementResolverService.parseRow(bpdu(access, "32768", "20", access, "32768", "20", access, "0x8018", "20", "0"), by);
    List<Announcement> found = by.values().stream().map(LinkAnnouncementResolverService.Builder::build).toList();
    assertThat(found).extracting(Announcement::nativeVlan, Announcement::stpRoot).containsExactly(
        org.assertj.core.groups.Tuple.tuple(10, "32768/10/" + core),
        org.assertj.core.groups.Tuple.tuple(20, "32768/20/" + access));
    assertThat(found.get(1).description()).startsWith("STP VLAN 20: this bridge");
  }

  @Test
  void aBridgesVote_isWeighedBelowADeviceNamingItself() {
    Announcement stp = new Announcement("STP", "00:1a:2b:00:00:02", null, null, null, null, null, null, null,
        List.of(), null, Set.of("bridge"), null, null, 1, "4096/0/00:1a:2b:00:00:01");
    var votes = LinkAnnouncementResolverService.deviceVotes(
        List.of(new LinkAnnouncementResolverService.Placed("10.0.0.2", "mac", stp)));
    assertThat(votes.get("10.0.0.2")).singleElement().satisfies(v -> {
      assertThat(v.deviceType()).isEqualTo("ROUTER");
      assertThat(v.weight()).isEqualTo(LinkAnnouncementResolverService.STP_VOTE_WEIGHT);
    });
  }

  /** The real tshark pass over spanning-tree.pcap (see its .gen.py): the STP field names are right. */
  @Test
  void readsTheSpanningTreeCapture() throws Exception {
    assumeTrue(new ProcessBuilder("tshark", "-v").start().waitFor() == 0, "tshark not installed");
    List<Announcement> found =
        new LinkAnnouncementResolverService().resolve(new File("src/test/resources/fixtures/spanning-tree.pcap"));
    assertThat(found).extracting(Announcement::nativeVlan, Announcement::stpRoot).containsExactlyInAnyOrder(
        org.assertj.core.groups.Tuple.tuple(null, "4096/0/00:1a:2b:00:00:01"),
        org.assertj.core.groups.Tuple.tuple(null, "4096/0/00:1a:2b:00:00:01"),
        org.assertj.core.groups.Tuple.tuple(10, "32768/10/00:1a:2b:00:00:01"),
        org.assertj.core.groups.Tuple.tuple(20, "32768/20/00:1a:2b:00:00:02"));
  }
}
