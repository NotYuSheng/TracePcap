package com.tracepcap.knowledge.contributor;

import com.tracepcap.knowledge.spi.KnowledgeContext;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.when;

import com.tracepcap.analysis.spi.HostClassificationLookup;
import com.tracepcap.analysis.spi.HostClassificationLookup.HostFacts;
import com.tracepcap.knowledge.spi.CaseKnowledge;
import com.tracepcap.knowledge.spi.CaseKnowledgeBuilder;
import com.tracepcap.knowledge.spi.EntityRef;
import com.tracepcap.knowledge.spi.EntityType;
import com.tracepcap.knowledge.spi.Grade;
import com.tracepcap.knowledge.spi.Relationship;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

@ExtendWith(MockitoExtension.class)
class HostIdentityContributorTest {

  private static final UUID FILE = UUID.randomUUID();

  @Mock private HostClassificationLookup hostClassificationLookup;

  private CaseKnowledge run(HostFacts... hosts) {
    when(hostClassificationLookup.hostFacts(FILE)).thenReturn(List.of(hosts));
    CaseKnowledgeBuilder board = new CaseKnowledgeBuilder(FILE);
    new HostIdentityContributor(null, null, null, null, null, null, null).contribute(KnowledgeContext.of(FILE, null, hostClassificationLookup, com.tracepcap.common.net.LocalityRules.RFC_ONLY), board);
    return board.build();
  }

  @Test
  void kerberosSignIn_postsHostAndUserEntitiesAndAMeasuredSignedInAsEdge() {
    HostFacts victim =
        new HostFacts(
            "172.16.1.66", "00:1e:64:ec:f3:08", "Intel Corporate", "DESKTOP-SKBR25F", "mdns",
            "ccollier", "kerberos_as_req", "Clark Collier", 1, 128, "LAPTOP_DESKTOP", 100, List.of());

    CaseKnowledge k = run(victim);

    assertThat(k.entitiesOfType(EntityType.HOST)).singleElement()
        .satisfies(h -> assertThat(h.key()).isEqualTo("172.16.1.66"));
    assertThat(k.entitiesOfType(EntityType.USER)).singleElement().satisfies(u -> {
      assertThat(u.key()).isEqualTo("ccollier"); // the Kerberos principal
      assertThat(u.attributes()).containsEntry("realName", "Clark Collier"); // the LDAP display name
    });

    List<Relationship> signedIn = k.relationshipsWithPredicate("signed-in-as");
    assertThat(signedIn).singleElement().satisfies(r -> {
      assertThat(r.from()).isEqualTo(EntityRef.host("172.16.1.66"));
      assertThat(r.to()).isEqualTo(EntityRef.user("ccollier"));
      assertThat(r.grade()).isEqualTo(Grade.MEASURED); // Kerberos AS-REQ is measured
    });
  }

  @Test
  void ldapOnlySignIn_isGradedReported() {
    HostFacts host =
        new HostFacts(
            "10.0.0.5", null, null, null, null, "Clark Collier", "ldap_dn", null, 1, null,
            "LAPTOP_DESKTOP", 80, List.of());

    CaseKnowledge k = run(host);

    assertThat(k.relationshipsWithPredicate("signed-in-as")).singleElement()
        .satisfies(r -> assertThat(r.grade()).isEqualTo(Grade.REPORTED));
  }

  @Test
  void hostWithNoSignIn_postsOnlyTheHost() {
    HostFacts host =
        new HostFacts("10.0.0.9", null, null, null, null, null, null, null, 0, 64, "SERVER", 90, List.of("dns"));

    CaseKnowledge k = run(host);

    assertThat(k.entitiesOfType(EntityType.HOST)).hasSize(1);
    assertThat(k.entitiesOfType(EntityType.USER)).isEmpty();
    assertThat(k.relationshipsWithPredicate("signed-in-as")).isEmpty();
  }

  @Test
  void theHostsOtherFacts_goOnTheBoard_soTheStoryAndChecksHearThem() {
    // #1665: OS, VM MAC, failover address, identity warning, network, role label, other users,
    // and MACs that claimed the address, each from its own lookup.
    var os = org.mockito.Mockito.mock(com.tracepcap.analysis.spi.OsFingerprintLookup.class);
    var roles = org.mockito.Mockito.mock(com.tracepcap.analysis.spi.RoleLabelLookup.class);
    var nets = org.mockito.Mockito.mock(com.tracepcap.analysis.spi.CaptureNetworkLookup.class);
    var logons = org.mockito.Mockito.mock(com.tracepcap.analysis.spi.WindowsLogonLookup.class);
    var macs = org.mockito.Mockito.mock(com.tracepcap.analysis.spi.IpMacObservationLookup.class);
    when(os.guessesFor(FILE)).thenReturn(List.of(
        new com.tracepcap.analysis.spi.OsFingerprintLookup.OsGuess("10.0.0.7", "REQUEST", "Windows", "10 or 11", "win",
            false, "tracepcap", 90, false, "sig", "m", 12),
        new com.tracepcap.analysis.spi.OsFingerprintLookup.OsGuess("10.0.0.7", "REQUEST", "Nmap", "SYN scan", "!",
            false, "p0f", 80, false, "sig", "m", 3)));
    when(roles.labelsFor(FILE)).thenReturn(List.of(
        new com.tracepcap.analysis.spi.RoleLabelLookup.RoleLabel("IP", "10.0.0.7", "Payroll workstation", null, false, true)));
    when(nets.networks(FILE)).thenReturn(new com.tracepcap.analysis.dto.segments.NetworkSegmentsResponse(List.of(), List.of(), List.of()));
    when(macs.ipMacObservations(FILE)).thenReturn(List.of(
        new com.tracepcap.analysis.spi.IpMacObservationLookup.IpMacs("10.0.0.7", List.of("00:50:56:aa:bb:cc", "00:50:56:aa:bb:dd"))));
    when(logons.logonsFor(FILE, "10.0.0.7")).thenReturn(List.of(
        new com.tracepcap.analysis.spi.WindowsLogonLookup.WindowsLogon("anna", "kerberos_as_req", null, null, null, "CORP", null, null, 3, false),
        new com.tracepcap.analysis.spi.WindowsLogonLookup.WindowsLogon("svc_backup", "kerberos_as_req", null, null, null, "CORP", null, null, 1, false)));
    HostFacts host = new HostFacts("10.0.0.7", "00:50:56:aa:bb:cc", "VMware", null, null, "anna", "kerberos_as_req",
        null, 2, 128, "LAPTOP_DESKTOP", 70, List.of(), List.of(128), null, "Two hostnames asked for over DHCP");

    when(hostClassificationLookup.hostFacts(FILE)).thenReturn(List.of(host));
    CaseKnowledgeBuilder board = new CaseKnowledgeBuilder(FILE);
    new HostIdentityContributor(os, roles, nets, logons, macs, null, null)
        .contribute(KnowledgeContext.of(FILE, null, hostClassificationLookup, com.tracepcap.common.net.LocalityRules.RFC_ONLY), board);

    assertThat(board.build().entitiesOfType(EntityType.HOST)).singleElement().satisfies(h -> assertThat(h.attributes())
        .containsEntry("os", "Windows 10 or 11")
        .containsEntry("osConfidence", 90)
        .containsEntry("scanTool", "Nmap SYN scan")
        .containsEntry("macKind", "VIRTUAL_MACHINE")
        .containsEntry("hypervisor", "VMware")
        .containsEntry("identityWarning", "Two hostnames asked for over DHCP")
        .containsEntry("roleLabel", "Payroll workstation")
        .containsEntry("roleLabelStatus", "stale")
        .containsEntry("signedInUsers", List.of("anna", "svc_backup"))
        .containsEntry("macsClaimingAddress", List.of("00:50:56:aa:bb:cc", "00:50:56:aa:bb:dd")));
  }

  @Test
  void aLookupThatFails_leavesItsFactOff_notTheHost() {
    var os = org.mockito.Mockito.mock(com.tracepcap.analysis.spi.OsFingerprintLookup.class);
    when(os.guessesFor(FILE)).thenThrow(new IllegalStateException("db down"));
    when(hostClassificationLookup.hostFacts(FILE)).thenReturn(List.of(
        new HostFacts("10.0.0.9", null, null, null, null, null, null, null, 0, 64, "SERVER", 90, List.of())));
    CaseKnowledgeBuilder board = new CaseKnowledgeBuilder(FILE);
    new HostIdentityContributor(os, null, null, null, null, null, null)
        .contribute(KnowledgeContext.of(FILE, null, hostClassificationLookup, com.tracepcap.common.net.LocalityRules.RFC_ONLY), board);
    assertThat(board.build().entitiesOfType(EntityType.HOST)).singleElement()
        .satisfies(h -> assertThat(h.attributes()).doesNotContainKey("os").containsEntry("deviceType", "SERVER"));
  }
}
