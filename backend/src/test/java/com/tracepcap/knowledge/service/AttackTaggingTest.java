package com.tracepcap.knowledge.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.analysis.spi.IdsAlertLookup.IdsAlertFacts;
import com.tracepcap.analysis.spi.IdsRuleMetadata;
import com.tracepcap.common.attack.AttackTag;
import com.tracepcap.knowledge.spi.Answer;
import com.tracepcap.knowledge.spi.Grade;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/** A STRRAT-shaped capture: an untagged C2 rule, a tagged lookup rule, and the c2 check (#1477). */
class AttackTaggingTest {

  private static IdsAlertFacts alert(long sid, String sig, String category, String src, int sport, String dst, int dport) {
    return new IdsAlertFacts(null, null, src, sport, dst, dport, sid, 1, sig, category, 1, null, null, null,
        Map.of(), null, null, null, null, null);
  }

  private static final IdsRuleMetadata RULES = sid -> {
    if (sid == 2030358L) return Optional.of(new IdsRuleMetadata.RuleInfo(true, "STRRAT", List.of(), "command-and-control"));
    if (sid == 2022082L) return Optional.of(new IdsRuleMetadata.RuleInfo(true, null, List.of(AttackTag.technique(
        "TA0007", "T1614", "System Location Discovery", AttackTag.Source.RULE, "rule metadata")), "external-ip-check"));
    return Optional.empty();
  };

  /** Runs the grouping through the read port's default aggregates, as the adapter's SQL would. */
  private static Map<String, List<AttackTagging.TechniqueEvidence>> group(
      List<Answer> answers, List<IdsAlertFacts> records, java.util.Set<String> c2s) {
    com.tracepcap.analysis.spi.IdsAlertLookup fake = new com.tracepcap.analysis.spi.IdsAlertLookup() {
      public List<AnomalyFacts> anomaliesFor(java.util.UUID id) { return List.of(); }
      public List<IdsAlertFacts> forConversation(java.util.UUID id) { return List.of(); }
      public List<IdsAlertFacts> forFile(java.util.UUID id) { return records; }
    };
    return AttackTagging.group(answers, fake.countsBySignature(null), fake.endpointsInvolving(null, c2s), RULES);
  }

  /** A C2 that also scanned someone isn't credited with the scan's source port. */
  @Test
  void aC2sClientPortIsNotItsServicePort() {
    var records = List.of(alert(2030358L, "ET SCAN from the C2", "Detection of a Network Scan",
        "203.0.113.5", 51544, "10.0.0.9", 443));
    Answer c2 = new Answer("c2", "203.0.113.5 — C2", Grade.MEASURED, List.of(), List.of(), Map.of("address", "203.0.113.5"));
    var c2Tags = group(List.of(c2), records, java.util.Set.of("203.0.113.5")).get("TA0011");
    assertThat(c2Tags).filteredOn(e -> e.tag().source() == AttackTag.Source.CHECK)
        .singleElement().satisfies(e -> assertThat(e.tag().techniqueId()).isNull());
  }

  /** Totals cover every rule; only the list shown is cut to ten. */
  @Test
  void totalsCountEveryRuleEvenPastTheTenShown() {
    List<IdsAlertFacts> records = new ArrayList<>();
    for (int r = 0; r < 15; r++) {
      for (int i = 0; i < r + 1; i++) {
        records.add(alert(2030358L, "rule " + r, "Malware Command and Control Activity Detected", "a", 1000, "b", 2000));
      }
    }
    var e = group(List.of(), records, java.util.Set.of()).get("TA0011").get(0);
    assertThat(e.count()).isEqualTo(120);
    assertThat(e.signatures()).hasSize(10);
    assertThat(CategoryCoverage.alertCount(List.of(e))).isEqualTo(120);
  }

  @Test
  void checksRulesAndRuleClassesEachTagTheirTactic() {
    List<IdsAlertFacts> records = new ArrayList<>();
    for (int i = 0; i < 3; i++) {
      records.add(alert(2030358L, "ET MALWARE STRRAT CnC Checkin", "Malware Command and Control Activity Detected",
          "10.7.10.47", 50000 + i, "141.98.10.79", 12132));
    }
    records.add(alert(2022082L, "ET INFO External IP Lookup ip-api.com", "Device Retrieving External IP Address Detected",
        "10.7.10.47", 51000, "208.95.112.1", 80));
    records.add(alert(2022082L, "ET INFO External IP Lookup ip-api.com", "Device Retrieving External IP Address Detected",
        "10.7.10.47", 51001, "208.95.112.1", 80));
    // A rule outside the ruleset, whose logged class says nothing about a tactic.
    records.add(alert(9000001L, "LOCAL rule", "Potential Corporate Privacy Violation", "10.7.10.47", 1, "1.1.1.1", 2));
    Answer c2 = new Answer("c2", "141.98.10.79 — C2 for STRRAT", Grade.MEASURED, List.of(), List.of(),
        Map.of("address", "141.98.10.79"));

    var byTactic = group(List.of(c2), records, java.util.Set.of("141.98.10.79"));

    assertThat(byTactic).containsOnlyKeys("TA0011", "TA0007");
    var c2Tags = byTactic.get("TA0011");
    assertThat(c2Tags).extracting(e -> e.tag().source()).containsExactly(AttackTag.Source.CHECK, AttackTag.Source.RULE_CLASS);
    assertThat(c2Tags.get(0).tag().techniqueId()).isEqualTo("T1571");
    assertThat(c2Tags.get(0).evidence()).isEqualTo("141.98.10.79 — C2 for STRRAT");
    assertThat(c2Tags.get(1).count()).isEqualTo(3);
    assertThat(c2Tags.get(1).evidence()).isEqualTo("3 alerts: ET MALWARE STRRAT CnC Checkin");
    assertThat(c2Tags.get(1).signatures()).containsExactly("ET MALWARE STRRAT CnC Checkin");

    var discovery = byTactic.get("TA0007");
    assertThat(discovery).singleElement().satisfies(e -> {
      assertThat(e.tag().techniqueId()).isEqualTo("T1614");
      assertThat(e.count()).isEqualTo(2);
      assertThat(e.alertsBySignature()).containsEntry("ET INFO External IP Lookup ip-api.com", 2);
    });
  }

  /** An analyst's calls (#1481): a dismissal takes the machine's tag out; an addition on the same key stays. */
  @Test
  void callsApply_andADismissalNeverEatsAnAddition() {
    Map<String, List<AttackTagging.TechniqueEvidence>> tags = new java.util.LinkedHashMap<>();
    tags.put("TA0011", List.of(new AttackTagging.TechniqueEvidence(
        AttackTag.technique("TA0011", "T1071", "Application Layer Protocol", AttackTag.Source.RULE, "rule metadata"),
        4, "4 alerts", Map.of())));
    tags.put("TA0043", List.of(new AttackTagging.TechniqueEvidence(
        AttackTag.tactic("TA0043", AttackTag.Source.RULE_CLASS, "network-scan"), 34, "34 alerts", Map.of())));
    var out = AttackTagging.applyCalls(tags, List.of(
        new com.tracepcap.common.attack.AttackCalls.Call("TA0011", "T1071", "Application Layer Protocol", true, "HTTP check-ins", "alice"),
        new com.tracepcap.common.attack.AttackCalls.Call("TA0011", "T1071", null, false, "the rule misfires", "bob"),
        new com.tracepcap.common.attack.AttackCalls.Call("TA0043", null, null, false, "our own scanner", "bob")));
    assertThat(out.get("TA0011")).singleElement().satisfies(e -> {
      assertThat(e.tag().source()).isEqualTo(AttackTag.Source.ANALYST);
      assertThat(e.evidence()).isEqualTo("HTTP check-ins");
    });
    assertThat(out).doesNotContainKey("TA0043");
  }

  /** Your detection rules that name a tactic tag it for the conversations they matched (#1481). */
  @Test
  void aDetectionRulesMatchesTagItsTactic() {
    var rules = List.of(
        new com.tracepcap.analysis.spi.DetectionRuleCatalog.RuleSummary("rat-port", "high", null, "global", "TA0011", "T1571"),
        new com.tracepcap.analysis.spi.DetectionRuleCatalog.RuleSummary("untagged", "low", null, "global", null, null),
        new com.tracepcap.analysis.spi.DetectionRuleCatalog.RuleSummary("never-fired", "low", null, "global", "TA0007", null));
    var tags = AttackTagging.fromDetectionRules(rules, Map.of("rat-port", 3L, "untagged", 9L));
    assertThat(tags).singleElement().satisfies(e -> {
      assertThat(e.tag().source()).isEqualTo(AttackTag.Source.DETECTION_RULE);
      assertThat(e.tag().techniqueId()).isEqualTo("T1571");
      assertThat(e.tag().basis()).isEqualTo("rat-port");
      assertThat(e.count()).isEqualTo(3);
      assertThat(e.evidence()).isEqualTo("3 conversations matched the detection rule rat-port");
    });
  }
}
