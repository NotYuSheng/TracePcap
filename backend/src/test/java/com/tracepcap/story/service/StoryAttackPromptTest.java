package com.tracepcap.story.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.common.attack.AttackTag;
import com.tracepcap.knowledge.service.AttackTagging.TechniqueEvidence;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The writer is given the capture's ATT&CK tags to cite, in matrix order, each with its source (#1479). */
class StoryAttackPromptTest {

  @Test
  void theBlockListsEachTacticsTechniquesWithWhereTheirTagCameFrom() {
    StringBuilder prompt = new StringBuilder();
    var given = StoryService.appendAttack(prompt, Map.of(
        "TA0011", List.of(
            new TechniqueEvidence(AttackTag.technique("TA0011", "T1571", "Non-Standard Port", AttackTag.Source.CHECK,
                "c2: port 12132"), 1, "141.98.10.79 — C2 for STRRAT", Map.of()),
            new TechniqueEvidence(AttackTag.tactic("TA0011", AttackTag.Source.RULE_CLASS, "command-and-control"), 102,
                "102 alerts: ET MALWARE STRRAT CnC Checkin", Map.of("ET MALWARE STRRAT CnC Checkin", 102))),
        "TA0007", List.of(
            new TechniqueEvidence(AttackTag.technique("TA0007", "T1614", "System Location Discovery", AttackTag.Source.RULE,
                "rule metadata"), 2, "2 alerts: ET INFO External IP Lookup ip-api.com (T1059 lookalike)", Map.of()))));
    String p = prompt.toString();
    assertThat(p).startsWith(StoryService.ATTACK_HEADER);
    // Matrix order: Discovery (TA0007) before Command and Control (TA0011).
    assertThat(p.indexOf("TA0007 Discovery")).isLessThan(p.indexOf("TA0011 Command and Control"));
    assertThat(p).contains("  - T1571 Non-Standard Port (TracePcap check c2: port 12132): 141.98.10.79 — C2 for STRRAT")
        .contains("  - tactic only (the IDS rule's class command-and-control, tactic only): 102 alerts")
        .contains("  - T1614 System Location Discovery (the IDS rule's own tag)");
    // The ids listed, not every id-shaped word in the evidence.
    assertThat(given).containsExactlyInAnyOrder("TA0011", "TA0007", "T1571", "T1614");
  }

  @Test
  void noTagsNoBlock() {
    StringBuilder prompt = new StringBuilder();
    assertThat(StoryService.appendAttack(prompt, Map.of())).isEmpty();
    assertThat(prompt).isEmpty();
  }
}
