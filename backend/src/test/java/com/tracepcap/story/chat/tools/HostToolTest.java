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

  private HostTool tool() {
    return new HostTool(hosts, conversations, networks, os, roles, mock(IpMacObservationLookup.class),
        mock(WindowsLogonLookup.class), geo);
  }

  @Test
  @SuppressWarnings("unchecked")
  void aLocalHost_carriesItsOsVmAndRoleLabel() throws Exception {
    when(hosts.hostFacts(FILE)).thenReturn(List.of(new HostFacts("10.0.0.7", "00:50:56:aa:bb:cc", "VMware", "PAYROLL-01",
        "dhcp", null, null, null, 0, 128, "SERVER", 80, List.of("smb"))));
    when(os.guessesFor(FILE)).thenReturn(List.of(new OsFingerprintLookup.OsGuess("10.0.0.7", "RESPONSE", "Windows",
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
}
