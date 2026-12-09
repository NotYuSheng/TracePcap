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

    var byTactic = AttackTagging.group(List.of(c2), records, RULES);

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
}
