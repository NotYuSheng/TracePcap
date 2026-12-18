package com.tracepcap.knowledge.contributor;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.tracepcap.analysis.spi.ConversationLookup;
import com.tracepcap.analysis.spi.ServiceAnnouncementLookup;
import com.tracepcap.analysis.spi.ServiceAnnouncementLookup.HostAnnouncement;
import com.tracepcap.analysis.spi.ServiceAnnouncementLookup.ServiceAnnouncement;
import com.tracepcap.knowledge.spi.CaseKnowledgeBuilder;
import com.tracepcap.knowledge.spi.Finding;
import com.tracepcap.knowledge.spi.KnowledgeContext;
import com.tracepcap.knowledge.spi.Severity;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;

/** SNMP managed in the clear (#1462). */
class SnmpContributorTest {

  private static final UUID FILE = UUID.randomUUID();

  private static HostAnnouncement agent(String ip, Map<String, String> details) {
    return new HostAnnouncement(ip, new ServiceAnnouncement("SNMP", "Network device", null, null, List.of(), details, 1));
  }

  @SuppressWarnings("unchecked")
  private static List<Finding> run(List<HostAnnouncement> agents) {
    ServiceAnnouncementLookup lookup = mock(ServiceAnnouncementLookup.class);
    when(lookup.announcementsByProtocol(FILE, "SNMP")).thenReturn(agents);
    ObjectProvider<ServiceAnnouncementLookup> provider = mock(ObjectProvider.class);
    when(provider.getIfAvailable()).thenReturn(lookup);
    CaseKnowledgeBuilder board = new CaseKnowledgeBuilder(FILE);
    new SnmpContributor(provider).contribute(
        KnowledgeContext.of(FILE, mock(ConversationLookup.class), null, com.tracepcap.common.net.LocalityRules.RFC_ONLY),
        board);
    return board.build().findingsOfCategory(SnmpContributor.SNMP_CLEARTEXT);
  }

  @Test
  void aDefaultCommunityOrAWrite_isHigh_anyOtherCommunityMedium_andAQuietAgentNothing() {
    List<Finding> f = run(List.of(
        agent("10.0.0.254", Map.of("sysname", "core-sw-1", "community", "a default community (public), in clear text",
            "set-requests", "1", "vendor", "Cisco")),
        agent("10.0.0.60", Map.of("community", "a community string, in clear text (v1/v2c)")),
        agent("10.0.0.61", Map.of("sysname", "printer-2"))));
    assertThat(f).hasSize(2);
    Finding sw = f.get(0);
    assertThat(sw.severity()).isEqualTo(Severity.HIGH);
    assertThat(sw.summary()).isEqualTo(
        "SNMP on 10.0.0.254 (core-sw-1) is managed in the clear: a default community (public), in clear text; 1 write (SetRequest)");
    assertThat(sw.attributes()).containsEntry("defaultCommunity", true).containsEntry("setRequests", 1)
        .containsEntry("vendor", "Cisco");
    assertThat(f.get(1).severity()).isEqualTo(Severity.MEDIUM);
    assertThat(f).noneMatch(x -> x.summary().contains("s3cr3t")).as("never the community's value");
  }
}
