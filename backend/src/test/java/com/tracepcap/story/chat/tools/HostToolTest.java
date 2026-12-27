package com.tracepcap.story.chat.tools;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracepcap.analysis.spi.CaptureNetworkLookup;
import com.tracepcap.analysis.spi.ConversationLookup;
import com.tracepcap.analysis.spi.GeoOrgLookup;
import com.tracepcap.analysis.spi.HostClassificationLookup;
import com.tracepcap.analysis.spi.HostClassificationLookup.HostFacts;
import com.tracepcap.analysis.spi.IpMacObservationLookup;
import com.tracepcap.analysis.spi.OsFingerprintLookup;
import com.tracepcap.analysis.spi.RoleLabelLookup;
import com.tracepcap.analysis.spi.WindowsLogonLookup;
import com.tracepcap.story.chat.ChatTool.ChatToolContext;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** The chat's host tool says what the knowledge board says about a host (#1665). */
class HostToolTest {

  private static final UUID FILE = UUID.randomUUID();
  private static final ChatToolContext CTX = new ChatToolContext(FILE, null);
  private static final ObjectMapper JSON = new ObjectMapper();

  private final HostClassificationLookup hosts = mock(HostClassificationLookup.class);
  private final ConversationLookup conversations = mock(ConversationLookup.class);
  private final CaptureNetworkLookup networks = mock(CaptureNetworkLookup.class);
  private final OsFingerprintLookup os = mock(OsFingerprintLookup.class);
  private final RoleLabelLookup roles = mock(RoleLabelLookup.class);
  private final GeoOrgLookup geo = mock(GeoOrgLookup.class);
  private final com.tracepcap.analysis.spi.ConversationArtifactLookup artifacts =
      mock(com.tracepcap.analysis.spi.ConversationArtifactLookup.class);
  private final com.tracepcap.analysis.spi.LinkAnnouncementLookup announcements =
      mock(com.tracepcap.analysis.spi.LinkAnnouncementLookup.class);

  private HostTool tool() {
    return new HostTool(hosts, conversations, networks, os, roles, mock(IpMacObservationLookup.class),
        mock(WindowsLogonLookup.class), geo, announcements, artifacts);
  }

  @Test
  @SuppressWarnings("unchecked")
  void aLocalHost_carriesItsOsVmAndRoleLabel() throws Exception {
    when(hosts.hostFacts(FILE)).thenReturn(List.of(new HostFacts("10.0.0.7", "00:50:56:aa:bb:cc", "VMware", "PAYROLL-01",
        "dhcp", null, null, null, 0, 128, "SERVER", 80, List.of("smb"))));
    when(os.guessesFor(FILE, "10.0.0.7")).thenReturn(List.of(new OsFingerprintLookup.OsGuess("10.0.0.7", "RESPONSE", "Windows",
        "Server 2019", "win", false, "tracepcap", 85, false, "s", "m", 4)));
    when(roles.labelsFor(FILE)).thenReturn(List.of(new RoleLabelLookup.RoleLabel("IP", "10.0.0.7", "Payroll file server",
        null, true, false)));

    var data = (Map<String, Object>) tool().run(CTX, JSON.readTree("{\"ip\":\"10.0.0.7\"}")).data();

    assertThat(data).containsEntry("os", "Windows Server 2019").containsEntry("macKind", "VIRTUAL_MACHINE")
        .containsEntry("hypervisor", "VMware").containsEntry("roleLabel", "Payroll file server")
        .containsEntry("roleLabelStatus", "confirmed");
  }

  @Test
  @SuppressWarnings("unchecked")
  void anInternetAddress_saysWhoOwnsIt_andWhatKind() throws Exception {
    when(hosts.hostFacts(FILE)).thenReturn(List.of());
    var at = java.time.LocalDateTime.of(2026, 1, 1, 10, 0);
    var flow = new ConversationLookup.FlowIdentity("10.0.0.7", 40000, "203.0.113.9", 443, null, null, "TCP", 8, 4600, at, at.plusSeconds(1));
    var findings = new ConversationLookup.Findings("TLS", null, "Web", List.of(), List.of(), List.of(), List.of());
    when(conversations.conversationFactsForIp(FILE, "203.0.113.9")).thenReturn(List.of(
        new ConversationLookup.ConversationFacts(UUID.randomUUID(), UUID.randomUUID(), flow, null, findings)));
    when(geo.placesFor(anyList())).thenReturn(Map.of("203.0.113.9", new GeoOrgLookup.IpPlace("203.0.113.9", "AS14061",
        "DigitalOcean, LLC", "US", "United States", null, null, null, "mmdb")));

    var data = (Map<String, Object>) tool().run(CTX, JSON.readTree("{\"ip\":\"203.0.113.9\"}")).data();

    assertThat(data).containsEntry("org", "DigitalOcean, LLC").containsEntry("orgKind", "HOSTING")
        .containsEntry("asn", "AS14061").containsEntry("country", "US");
  }

  @Test
  @SuppressWarnings("unchecked")
  void whatADeviceAnnouncedOverLldp_isReturned_asItsOwnClaim() throws Exception {
    when(hosts.hostFacts(FILE)).thenReturn(List.of(new HostFacts("10.0.0.2", "00:1b:54:00:00:02", "Cisco", null,
        null, null, null, null, 0, 255, "ROUTER", 90, List.of())));
    when(announcements.announcementsFor(FILE, "10.0.0.2")).thenReturn(List.of(
        new com.tracepcap.analysis.spi.LinkAnnouncementLookup.LinkAnnouncement("CDP", "mac",
            "00:1b:54:00:00:09", "edge-sw9", null, "WS-C9200", null, "Gi1/0/1", null, List.of(), 20, List.of("bridge"),
            null, null, 1, null),
        new com.tracepcap.analysis.spi.LinkAnnouncementLookup.LinkAnnouncement("LLDP", "management-address",
            "00:1b:54:00:00:02", "core-sw1", null, "WS-C2960", "IOS 15.2", "Gi0/1", "Uplink to core", List.of("10.0.0.2"),
            10, List.of("bridge", "router"), null, null, 4, null)));

    var data = (Map<String, Object>) tool().run(CTX, JSON.readTree("{\"ip\":\"10.0.0.2\"}")).data();

    // The management-address match wins over a MAC match, and says how it was tied to the host.
    assertThat(data).containsEntry("announcedVia", "LLDP").containsEntry("announcedName", "core-sw1")
        .containsEntry("announcedMatchedBy", "management-address")
        .containsEntry("announcedPlatform", "WS-C2960").containsEntry("announcedPort", "Uplink to core")
        .containsEntry("announcedCapabilities", List.of("bridge", "router")).containsEntry("nativeVlan", 10);
  }

  @Test
  @SuppressWarnings("unchecked")
  void aHost_listsTheWebsitesItReachedMost() throws Exception {
    when(hosts.hostFacts(FILE)).thenReturn(List.of(new HostFacts("10.0.0.5", null, null, null, null, null, null, null,
        0, 128, "LAPTOP_DESKTOP", 60, List.of())));
    // Asked for this one client only, not the capture-wide site list (#1665 review).
    when(artifacts.websitesByClient(FILE, "10.0.0.5", 10)).thenReturn(Map.of("10.0.0.5", List.of("exfil.example.com")));

    var data = (Map<String, Object>) tool().run(CTX, JSON.readTree("{\"ip\":\"10.0.0.5\"}")).data();

    assertThat(data).containsEntry("websitesReached", List.of("exfil.example.com"));
  }
}
