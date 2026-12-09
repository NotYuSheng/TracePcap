package com.tracepcap.knowledge.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.common.attack.AttackTag;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** An analyst adds or dismisses an ATT&CK tag by hand (#1481). */
class AttackOverridesTest {

  private static AttackTagging.TechniqueEvidence ev(AttackTag tag) {
    return new AttackTagging.TechniqueEvidence(tag, 3, "3 alerts", Map.of());
  }

  @Test
  void readsAddedAndDismissedCalls_andIgnoresMalformedOnes() {
    var added = AttackOverrides.parse("TA0011:T1071", "ADDED:Application Layer Protocol", "HTTP beacon", "alice");
    assertThat(added.added()).isTrue();
    assertThat(added.techniqueName()).isEqualTo("Application Layer Protocol");
    var tacticOnly = AttackOverrides.parse("TA0043:-", "DISMISSED", "a test scan", "bob");
    assertThat(tacticOnly.added()).isFalse();
    assertThat(tacticOnly.techniqueId()).isNull();
    assertThat(AttackOverrides.parse("TA0035:T1430", "DISMISSED", null, null)).isNull(); // a Mobile tactic
    assertThat(AttackOverrides.parse("TA0011:nope", "DISMISSED", null, null)).isNull();
    assertThat(AttackOverrides.parse("TA0011:T1071", "MAYBE", null, null)).isNull();
    assertThat(AttackOverrides.key("TA0011", null)).isEqualTo("TA0011:-");
  }

  @Test
  void aDismissalTakesTheTagOutWhateverItsSource_anAdditionGoesInAsTheAnalysts() {
    Map<String, List<AttackTagging.TechniqueEvidence>> tags = new LinkedHashMap<>();
    tags.put("TA0011", List.of(
        ev(AttackTag.technique("TA0011", "T1571", "Non-Standard Port", AttackTag.Source.CHECK, "c2: port 12132")),
        ev(AttackTag.tactic("TA0011", AttackTag.Source.RULE_CLASS, "command-and-control"))));
    tags.put("TA0043", List.of(ev(AttackTag.tactic("TA0043", AttackTag.Source.RULE_CLASS, "network-scan"))));

    var out = AttackOverrides.apply(tags, List.of(
        new AttackOverrides.Call("TA0011", "T1571", null, false, "port is the vendor's", "alice"),
        new AttackOverrides.Call("TA0043", null, null, false, "our own scanner", "alice"),
        new AttackOverrides.Call("TA0011", "T1071", "Application Layer Protocol", true, "HTTP check-ins", "bob")));

    // T1571 gone; the tactic-only C2 tag stays; the analyst's T1071 leads.
    assertThat(out.get("TA0011")).extracting(e -> e.tag().techniqueId(), e -> e.tag().source())
        .containsExactly(
            org.assertj.core.groups.Tuple.tuple("T1071", AttackTag.Source.ANALYST),
            org.assertj.core.groups.Tuple.tuple(null, AttackTag.Source.RULE_CLASS));
    assertThat(out.get("TA0011").get(0).evidence()).isEqualTo("HTTP check-ins");
    assertThat(out.get("TA0011").get(0).tag().basis()).isEqualTo("bob");
    // The only Reconnaissance tag dismissed: the tactic has none left.
    assertThat(out).doesNotContainKey("TA0043");
  }
}
