package com.tracepcap.knowledge.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.knowledge.question.C2Question;
import com.tracepcap.knowledge.question.DataTransferQuestion;
import com.tracepcap.knowledge.question.DownloadsQuestion;
import com.tracepcap.knowledge.question.KerberosAttackQuestion;
import com.tracepcap.knowledge.question.LateralMovementQuestion;
import com.tracepcap.knowledge.question.MalwareQuestion;
import com.tracepcap.knowledge.question.RemoteAccessQuestion;
import com.tracepcap.knowledge.question.SignedInUserQuestion;
import com.tracepcap.knowledge.question.VictimQuestion;
import com.tracepcap.knowledge.service.CategoryCoverage.CategoryStatus;
import com.tracepcap.knowledge.service.CategoryCoverage.Status;
import com.tracepcap.knowledge.spi.Category;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/** The four statuses (docs/architecture/investigation-framework.rst, "The four statuses"). */
class CategoryCoverageTest {

  private static final List<CategoryCatalogue.Entry> ENTRIES = new CategoryCatalogue(List.of(
      new VictimQuestion(), new SignedInUserQuestion(), new MalwareQuestion(), new C2Question(),
      new DownloadsQuestion(), new DataTransferQuestion(), new RemoteAccessQuestion(),
      new LateralMovementQuestion(), new KerberosAttackQuestion())).entries();

  private static Map<Category, CategoryStatus> run(
      Set<String> answered, Set<String> ruledOut, Set<String> l7, Set<String> apps) {
    return CategoryCoverage.compute(ENTRIES, answered, ruledOut, l7, apps).stream()
        .collect(Collectors.toMap(CategoryStatus::category, s -> s));
  }

  @Test
  void anAnswerAnswersEveryCategoryItsQuestionCovers() {
    var m = run(Set.of("c2"), Set.of(), Set.of("DNS"), Set.of());
    assertThat(m.get(Category.C2_SERVER).status()).isEqualTo(Status.ANSWERED);
    assertThat(m.get(Category.COMMAND_AND_CONTROL).status()).isEqualTo(Status.ANSWERED);
  }

  @Test
  void answeredBeatsRuledOut() {
    // One C2 confirmed, another candidate rejected: the category is answered.
    var m = run(Set.of("c2"), Set.of("c2"), Set.of(), Set.of());
    assertThat(m.get(Category.C2_SERVER).status()).isEqualTo(Status.ANSWERED);
  }

  @Test
  void candidatesAllRejectedIsRuledOut() {
    var m = run(Set.of(), Set.of("kerberos-attack"), Set.of("KERBEROS"), Set.of());
    assertThat(m.get(Category.CREDENTIAL_ACCESS).status()).isEqualTo(Status.RULED_OUT);
  }

  @Test
  void oneCheckRulingOutItsCandidateLeavesTheOthersOpen() {
    // Remote access rejected a TeamViewer peer; the c2 and malware checks concluded nothing.
    var m = run(Set.of(), Set.of("remote-access"), Set.of("DNS"), Set.of());
    assertThat(m.get(Category.COMMAND_AND_CONTROL).status()).isEqualTo(Status.OPEN);
    assertThat(m.get(Category.REMOTE_ACCESS_SERVER).status()).isEqualTo(Status.RULED_OUT);
  }

  @Test
  void aLeadInTheCaptureKeepsACategoryOpenThoughItsCheckHasNoTraffic() {
    // NTLM but no Kerberos: the Kerberos check can't run, but NTLM is still worth a look.
    CategoryStatus cred = run(Set.of(), Set.of(), Set.of("NTLMSSP"), Set.of())
        .get(Category.CREDENTIAL_ACCESS);
    assertThat(cred.status()).isEqualTo(Status.OPEN);
    assertThat(cred.leads()).extracting(CategoryCoverage.Lead::label).containsExactly("NTLM");
  }

  @Test
  void neverAndRarelyAreNotObservableWithTheirReason() {
    var m = run(Set.of(), Set.of(), Set.of("SMB2"), Set.of());
    assertThat(m.get(Category.ADVERSARY).status()).isEqualTo(Status.NOT_OBSERVABLE);
    assertThat(m.get(Category.PERSISTENCE).status()).isEqualTo(Status.NOT_OBSERVABLE);
    assertThat(m.get(Category.PERSISTENCE).reason()).contains("on the host");
  }

  @Test
  void missingTrafficIsNotObservableAndSaysWhich() {
    var m = run(Set.of(), Set.of(), Set.of("DNS", "TLS"), Set.of());
    CategoryStatus lateral = m.get(Category.LATERAL_MOVEMENT);
    assertThat(lateral.status()).isEqualTo(Status.NOT_OBSERVABLE);
    assertThat(lateral.reason()).isEqualTo("no SMB or DCE-RPC in this capture");
  }

  @Test
  void presentTrafficLeavesItOpen() {
    var m = run(Set.of(), Set.of(), Set.of("SMB2"), Set.of());
    assertThat(m.get(Category.LATERAL_MOVEMENT).status()).isEqualTo(Status.OPEN);
    assertThat(m.get(Category.LATERAL_MOVEMENT).unchecked()).isFalse();
  }

  @Test
  void aQuestionReadingAnyTrafficNeverGoesNotObservable() {
    // No HTTP, FTP or SMB: downloads are carved from any stream, so still open.
    var m = run(Set.of(), Set.of(), Set.of("QUIC"), Set.of());
    assertThat(m.get(Category.INITIAL_ACCESS).status()).isEqualTo(Status.OPEN);
    assertThat(m.get(Category.C2_SERVER).status()).isEqualTo(Status.OPEN);
  }

  @Test
  void aCategoryNoCheckCoversIsOpenNotNotObservable() {
    // The review's port-scan case: a gap in TracePcap mustn't read as a gap in the capture.
    CategoryStatus recon = run(Set.of(), Set.of(), Set.of(), Set.of()).get(Category.RECONNAISSANCE);
    assertThat(recon.status()).isEqualTo(Status.OPEN);
    assertThat(recon.unchecked()).isTrue();
    assertThat(recon.reason()).isEqualTo("no check covers this yet");
  }

  @Test
  void leadsLinkThePresentProtocolsByTheFilterTheyMatch() {
    var m = run(Set.of(), Set.of(), Set.of("TLS", "DNS", "SMB2"), Set.of("TLS", "SMBv23", "AnyDesk"));
    // TLS is linked by tshark's name even though nDPI has it too; SMB by nDPI's.
    assertThat(m.get(Category.C2_SERVER).leads())
        .extracting(CategoryCoverage.Lead::label, CategoryCoverage.Lead::query)
        .containsExactly(
            org.assertj.core.groups.Tuple.tuple("DNS", "l7Protocols=DNS"),
            org.assertj.core.groups.Tuple.tuple("TLS", "l7Protocols=TLS"));
    assertThat(m.get(Category.LATERAL_MOVEMENT).leads())
        .extracting(CategoryCoverage.Lead::query).containsExactly("apps=SMBv23");
    assertThat(m.get(Category.REMOTE_ACCESS_SERVER).leads())
        .extracting(CategoryCoverage.Lead::query).containsExactly("apps=AnyDesk");
  }

  @Test
  void notObservableCarriesNoLeads() {
    var m = run(Set.of(), Set.of(), Set.of("DNS"), Set.of());
    assertThat(m.get(Category.LATERAL_MOVEMENT).leads()).isEmpty();
  }

  private static CaptureContextService.CaptureContext context(String vantageKey, String label) {
    return context(vantageKey, label, 0);
  }

  private static CaptureContextService.CaptureContext context(
      String vantageKey, String label, long internalConversations) {
    var v = new CaptureContextService.VantagePoint(vantageKey, label, null,
        "MACHINE", 70, false, List.of(), vantageKey == null ? "too few to tell" : "why", null);
    return new CaptureContextService.CaptureContext(v,
        new CaptureContextService.Completeness("Complete", "complete", List.of()),
        new CaptureContextService.TimeSpan(null, null, 60_000L, "1 min, from to"),
        internalConversations);
  }

  private static Map<Category, CategoryStatus> withContext(
      CaptureContextService.CaptureContext ctx, Set<String> apps) {
    return CategoryCoverage.withContext(
            CategoryCoverage.compute(ENTRIES, Set.of(), Set.of(), Set.of(), apps), ctx)
        .stream().collect(Collectors.toMap(CategoryStatus::category, s -> s));
  }

  @Test
  void theCaptureContextAnswersItsThreeCategories() {
    var m = withContext(context("sensor", "On a honeypot or sensor"), Set.of());
    assertThat(m.get(Category.VANTAGE_POINT).status()).isEqualTo(Status.ANSWERED);
    assertThat(m.get(Category.VANTAGE_POINT).reason()).isEqualTo("On a honeypot or sensor (inferred)");
    assertThat(m.get(Category.COMPLETENESS).reason()).isEqualTo("Complete");
    assertThat(m.get(Category.TIME_SPAN).reason()).isEqualTo("1 min, from to");
  }

  @Test
  void anUndeterminedVantageStaysOpenWithWhy() {
    var m = withContext(context(null, null), Set.of());
    assertThat(m.get(Category.VANTAGE_POINT).status()).isEqualTo(Status.OPEN);
    assertThat(m.get(Category.VANTAGE_POINT).reason()).isEqualTo("too few to tell");
  }

  @Test
  void fromTheUplinkLateralMovementCantBeSeenUnlessThereIsTrafficForIt() {
    var m = withContext(context("uplink", "On the internet uplink"), Set.of());
    assertThat(m.get(Category.LATERAL_MOVEMENT).status()).isEqualTo(Status.NOT_OBSERVABLE);
    assertThat(m.get(Category.LATERAL_MOVEMENT).reason()).contains("a capture inside the LAN would show it");
    // SMB crossing the uplink is still worth a look.
    var withSmb = withContext(context("uplink", "On the internet uplink"), Set.of("SMBv23"));
    assertThat(withSmb.get(Category.LATERAL_MOVEMENT).status()).isEqualTo(Status.OPEN);
  }

  @Test
  void fromTheUplinkInternalTrafficInTheCaptureKeepsLateralMovementOpen() {
    var m = withContext(context("uplink", "On the internet uplink", 1500), Set.of());
    // Not the uplink's reason: with no SMB it is phase 2's "no SMB or DCE-RPC" (and with SMB, open).
    assertThat(m.get(Category.LATERAL_MOVEMENT).reason()).doesNotContain("uplink");
  }

  // ── The honeypot role ──────────────────────────────────────────────────────────────────────

  private static HoneypotRoleService.HostRole host(String ip, String label, String honeypot,
      String basis, String reason) {
    return new HoneypotRoleService.HostRole(ip, label, honeypot, basis, 80, false, List.of(),
        List.of(), reason, null);
  }

  private static CategoryStatus honeypot(HoneypotRoleService.HoneypotReport r) {
    return CategoryCoverage.withHoneypots(
            CategoryCoverage.compute(ENTRIES, Set.of(), Set.of(), Set.of(), Set.of()), r, null)
        .stream().filter(s -> s.category() == Category.HONEYPOT).findFirst().orElseThrow();
  }

  @Test
  void onASensorNoSignatureLeavesItOpenNotRuledOut() {
    var ctx = context("sensor", "On a honeypot or sensor");
    var s = CategoryCoverage.withHoneypots(
            CategoryCoverage.compute(ENTRIES, Set.of(), Set.of(), Set.of(), Set.of()),
            new HoneypotRoleService.HoneypotReport(List.of(), 0, 3, "v"), ctx)
        .stream().filter(x -> x.category() == Category.HONEYPOT).findFirst().orElseThrow();
    assertThat(s.status()).isEqualTo(Status.OPEN);
    assertThat(s.reason()).startsWith("the capture reads as taken on a honeypot or sensor")
        .contains("high-interaction honeypot");
  }

  @Test
  void aHostReadAsAHoneypotAnswersTheCategory() {
    var s = honeypot(new HoneypotRoleService.HoneypotReport(List.of(
        host("198.51.100.45", "Honeypot", "Dionaea", "MACHINE", "x")), 0, 2, "v"));
    assertThat(s.status()).isEqualTo(Status.ANSWERED);
    assertThat(s.unchecked()).isFalse();
    assertThat(s.reason()).isEqualTo("198.51.100.45 is a Dionaea honeypot (inferred)");
  }

  @Test
  void aSignatureWithoutEnoughElseLeavesItOpenWithWhy() {
    var s = honeypot(new HoneypotRoleService.HoneypotReport(List.of(
        host("203.0.113.5", null, "Cowrie", "MACHINE", "its signals add up to 30 points of the 60 a"
            + " honeypot needs")), 0, 3, "v"));
    assertThat(s.status()).isEqualTo(Status.OPEN);
    assertThat(s.reason()).isEqualTo("203.0.113.5 points at Cowrie, but its signals add up to 30"
        + " points of the 60 a honeypot needs");
  }

  @Test
  void serversCheckedWithNoMatchRuleItOut() {
    var s = honeypot(new HoneypotRoleService.HoneypotReport(List.of(), 0, 4, "v"));
    assertThat(s.status()).isEqualTo(Status.RULED_OUT);
    assertThat(s.reason()).isEqualTo("no server matched a honeypot signature (4 servers checked)");
  }

  @Test
  void anAnalystSayingNotAHoneypotRulesItOut() {
    var s = honeypot(new HoneypotRoleService.HoneypotReport(List.of(
        host("198.51.100.22", "Not a honeypot", null, "HUMAN", "bastion")), 0, 1, "v"));
    assertThat(s.status()).isEqualTo(Status.RULED_OUT);
    assertThat(s.reason()).isEqualTo("198.51.100.22 is not a honeypot (set by an analyst)");
  }

  @Test
  void serversWithOnlyAStockBannerAreCountedAndRuledOut() {
    var s = honeypot(new HoneypotRoleService.HoneypotReport(List.of(), 12, 1476, "v"));
    assertThat(s.status()).isEqualTo(Status.RULED_OUT);
    assertThat(s.reason()).isEqualTo("no server showed enough: 12 sent only a stock honeypot banner,"
        + " which real servers send too (1476 servers checked)");
  }

  @Test
  void noBannersAtAllLeaveItOpen() {
    var s = honeypot(new HoneypotRoleService.HoneypotReport(List.of(), 0, 0, "v"));
    assertThat(s.status()).isEqualTo(Status.OPEN);
    assertThat(s.reason()).contains("no server banners or certificates");
  }

  private static AttackTagging.TechniqueEvidence alerts(String tactic, String technique, String sig, int n) {
    var tag = technique == null
        ? com.tracepcap.common.attack.AttackTag.tactic(tactic, com.tracepcap.common.attack.AttackTag.Source.RULE_CLASS, "x")
        : com.tracepcap.common.attack.AttackTag.technique(tactic, technique, "n", com.tracepcap.common.attack.AttackTag.Source.RULE, "rule metadata");
    return new AttackTagging.TechniqueEvidence(tag, n, n + " alerts", Map.of(sig, n));
  }

  /** ATT&CK tags from IDS alerts give an uncovered or unseen tactic a lead (#1477). */
  @Test
  void alertsTaggedWithATacticOpenItWithALeadToThem() {
    var statuses = CategoryCoverage.compute(ENTRIES, Set.of("c2"), Set.of("data-transfer"), Set.of("DNS"), Set.of());
    var byTactic = Map.of(
        "TA0007", List.of(alerts("TA0007", "T1614", "ET INFO External IP Lookup ip-api.com", 2)),
        "TA0003", List.of(alerts("TA0003", "T1547", "ET MALWARE persistence beacon", 1)),
        "TA0010", List.of(alerts("TA0010", "T1041", "ET POLICY big upload", 4)),
        "TA0011", List.of(alerts("TA0011", null, "ET MALWARE STRRAT CnC Checkin", 3)));
    var m = CategoryCoverage.withTechniques(statuses, byTactic).stream()
        .collect(Collectors.toMap(CategoryStatus::category, s -> s));

    var discovery = m.get(Category.DISCOVERY);
    assertThat(discovery.status()).isEqualTo(Status.OPEN);
    assertThat(discovery.reason()).isEqualTo("no check covers this yet, but 2 IDS alerts here are tagged with it");
    assertThat(discovery.techniques()).hasSize(1);
    assertThat(discovery.leads()).anySatisfy(l -> {
      assertThat(l.label()).isEqualTo("IDS alerts tagged with it");
      assertThat(l.query()).isEqualTo("suricataAlerts=ET%20INFO%20External%20IP%20Lookup%20ip-api.com");
    });
    // Rarely on the wire, but here it is.
    assertThat(m.get(Category.PERSISTENCE).status()).isEqualTo(Status.OPEN);
    // Ruled out by the checks, reopened by the IDS.
    assertThat(m.get(Category.EXFILTRATION).status()).isEqualTo(Status.OPEN);
    assertThat(m.get(Category.EXFILTRATION).reason()).startsWith("the checks ruled it out, but");
    // Answered stays answered, with its techniques.
    assertThat(m.get(Category.COMMAND_AND_CONTROL).status()).isEqualTo(Status.ANSWERED);
    assertThat(m.get(Category.COMMAND_AND_CONTROL).techniques()).hasSize(1);
    // Untagged tactics are untouched.
    assertThat(m.get(Category.IMPACT).techniques()).isEmpty();
  }

  @Test
  void anAlertWhoseRuleGivesTwoTechniquesCountsOnce() {
    var tags = List.of(alerts("TA0011", "T1071", "sig", 5), alerts("TA0011", "T1573", "sig", 5));
    assertThat(CategoryCoverage.alertCount(tags)).isEqualTo(5);
  }

  @Test
  void aTacticTaggedOnlyByAChecksTechniqueSaysWhichCheck() {
    var statuses = CategoryCoverage.compute(ENTRIES, Set.of(), Set.of(), Set.of("HTTP"), Set.of());
    var tag = com.tracepcap.common.attack.AttackTag.technique("TA0002", "T1569.002", "Service Execution",
        com.tracepcap.common.attack.AttackTag.Source.CHECK, "lateral-movement: remote-service");
    var m = CategoryCoverage.withTechniques(statuses,
            Map.of("TA0002", List.of(new AttackTagging.TechniqueEvidence(tag, 1, "a → b", Map.of()))))
        .stream().collect(Collectors.toMap(CategoryStatus::category, s -> s));
    assertThat(m.get(Category.EXECUTION).status()).isEqualTo(Status.OPEN);
    assertThat(m.get(Category.EXECUTION).reason()).endsWith("the lateral-movement check tags it");
  }

  /** A guess from a rule's class never overturns a verdict; a never-visible tactic keeps its status. */
  @Test
  void weakOrUnseeableTagsShowButDontOverturn() {
    var statuses = CategoryCoverage.compute(ENTRIES, Set.of(), Set.of("data-transfer"), Set.of("DNS"), Set.of());
    var m = CategoryCoverage.withTechniques(statuses, Map.of(
            "TA0010", List.of(alerts("TA0010", null, "ET POLICY upload", 3)),
            "TA0042", List.of(alerts("TA0042", "T1583", "ET INFO newly registered domain", 2))))
        .stream().collect(Collectors.toMap(CategoryStatus::category, s -> s));
    assertThat(m.get(Category.EXFILTRATION).status()).isEqualTo(Status.RULED_OUT);
    assertThat(m.get(Category.EXFILTRATION).techniques()).hasSize(1);
    assertThat(m.get(Category.EXFILTRATION).leads()).anySatisfy(l -> assertThat(l.label()).isEqualTo("IDS alerts tagged with it"));
    assertThat(m.get(Category.RESOURCE_DEVELOPMENT).status()).isEqualTo(Status.NOT_OBSERVABLE);
    assertThat(m.get(Category.RESOURCE_DEVELOPMENT).techniques()).hasSize(1);
  }

  /** An overturned not-observable keeps its own reason, not a stock one. */
  @Test
  void anOverturnedVerdictKeepsItsReason() {
    var statuses = CategoryCoverage.compute(ENTRIES, Set.of(), Set.of(), Set.of("DNS"), Set.of());
    var m = CategoryCoverage.withTechniques(statuses, Map.of(
            "TA0008", List.of(alerts("TA0008", "T1021.002", "ET EXPLOIT SMB lateral", 1))))
        .stream().collect(Collectors.toMap(CategoryStatus::category, s -> s));
    assertThat(m.get(Category.LATERAL_MOVEMENT).status()).isEqualTo(Status.OPEN);
    assertThat(m.get(Category.LATERAL_MOVEMENT).reason())
        .isEqualTo("no SMB or DCE-RPC in this capture, but 1 IDS alert here is tagged with it");
  }

  /** A tactic shows the tags an analyst dismissed, so they can be seen and undone (#1481). */
  @Test
  void aTacticCarriesItsDismissedTags() {
    var statuses = CategoryCoverage.compute(ENTRIES, Set.of(), Set.of(), Set.of("DNS"), Set.of());
    var m = CategoryCoverage.withTechniques(statuses, Map.of(),
            List.of(new com.tracepcap.common.attack.AttackCalls.Call("TA0043", null, null, false, "our own scanner", "alice")))
        .stream().collect(Collectors.toMap(CategoryStatus::category, s -> s));
    assertThat(m.get(Category.RECONNAISSANCE).dismissed()).singleElement()
        .satisfies(c -> assertThat(c.reason()).isEqualTo("our own scanner"));
    assertThat(m.get(Category.DISCOVERY).dismissed()).isEmpty();
  }

  /** A detection rule that reopens a ruled-out tactic is named, with a link to its matches (#1481). */
  @Test
  void aDetectionRuleThatReopensATacticIsNamedAndLinked() {
    var statuses = CategoryCoverage.compute(ENTRIES, Set.of(), Set.of(), Set.of("DNS"), Set.of());
    var rule = new AttackTagging.TechniqueEvidence(
        new com.tracepcap.common.attack.AttackTag("TA0008", null, "T1021", null, com.tracepcap.common.attack.AttackTag.Source.DETECTION_RULE, "smb-admin-share"),
        3, "3 conversations matched the detection rule smb-admin-share", Map.of());
    var m = CategoryCoverage.withTechniques(statuses, Map.of("TA0008", List.of(rule)))
        .stream().collect(Collectors.toMap(CategoryStatus::category, s -> s));
    assertThat(m.get(Category.LATERAL_MOVEMENT).status()).isEqualTo(Status.OPEN);
    assertThat(m.get(Category.LATERAL_MOVEMENT).reason())
        .endsWith("but the detection rule smb-admin-share matched 3 conversations");
    assertThat(m.get(Category.LATERAL_MOVEMENT).leads())
        .anySatisfy(l -> assertThat(l.query()).isEqualTo("customSignatures=smb-admin-share"));
  }
}
