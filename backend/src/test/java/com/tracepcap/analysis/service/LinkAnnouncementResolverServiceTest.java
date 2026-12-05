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
                "00:1b:54:aa:00:07", "00:1b:54:aa:00:07"));
    assertThat(placed)
        .extracting(Placed::ip, Placed::matchedBy)
        .containsExactly(
            org.assertj.core.groups.Tuple.tuple("10.20.0.2", LinkAnnouncementResolverService.MATCHED_BY_MANAGEMENT),
            org.assertj.core.groups.Tuple.tuple("10.20.0.7", LinkAnnouncementResolverService.MATCHED_BY_MAC),
            // A management address that isn't a host in the capture places it nowhere; still kept.
            org.assertj.core.groups.Tuple.tuple(null, null));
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
}
