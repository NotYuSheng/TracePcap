package com.tracepcap.common.attack;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.tracepcap.knowledge.spi.Category;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import org.junit.jupiter.api.Test;

/** ATT&CK's tactics and how an alert gets its tags (#1477). */
class AttackMatrixTest {

  @Test
  void theFourteenTacticsInMatrixOrder_areTheCategoriesActivities() {
    assertThat(AttackMatrix.tacticIds()).hasSize(14);
    List<String> activities = Arrays.stream(Category.values())
        .filter(c -> c.axis() == Category.Axis.ACTIVITY).map(Category::attackId).toList();
    assertThat(activities).containsExactlyElementsOf(AttackMatrix.tacticIds());
    activities.forEach(id -> assertThat(AttackMatrix.tacticName(id)).isNotNull());
  }

  @Test
  void theRulesOwnTagsWinOverItsClass() {
    var own = List.of(AttackTag.technique("TA0007", "T1614", "System Location Discovery", AttackTag.Source.RULE, "rule metadata"));
    assertThat(AttackMatrix.forAlert(own, "trojan-activity", null)).isEqualTo(own);
  }

  @Test
  void theClassGivesATacticByShortNameOrByTheDescriptionAlertsLog() {
    assertThat(AttackMatrix.forAlert(List.of(), "network-scan", null)).singleElement()
        .satisfies(t -> assertThat(t.tacticId()).isEqualTo(AttackMatrix.RECONNAISSANCE));
    assertThat(AttackMatrix.forAlert(List.of(), null, "A Network Trojan was detected")).singleElement()
        .satisfies(t -> {
          assertThat(t.tacticId()).isEqualTo(AttackMatrix.COMMAND_AND_CONTROL);
          assertThat(t.techniqueId()).isNull();
        });
  }

  @Test
  void aClassThatNamesNoActivityGivesNoTag() {
    assertThat(AttackMatrix.forAlert(List.of(), "policy-violation", "Potential Corporate Privacy Violation")).isEmpty();
    assertThat(AttackMatrix.forAlert(List.of(), "misc-attack", null)).isEmpty();
    assertThat(AttackMatrix.forAlert(List.of(), null, null)).isEmpty();
  }

  @Test
  void ruleMetadataOfTheWrongShapeIsDropped_andUnpairedTechniquesGoUnderTheFirstTactic() {
    assertThat(AttackMatrix.fromRuleMetadata(List.of("TA0011"), List.of("T1071", "X99"), List.of("Application_Layer_Protocol"), "r"))
        .extracting(AttackTag::techniqueId).containsExactly("T1071");
    // Unpaired: the technique goes under the first tactic, and the second keeps a tactic-only tag.
    assertThat(AttackMatrix.fromRuleMetadata(List.of("TA0001", "TA0011"), List.of("T1189"), List.of(), "r"))
        .extracting(AttackTag::tacticId, AttackTag::techniqueId)
        .containsExactly(org.assertj.core.groups.Tuple.tuple("TA0001", "T1189"),
            org.assertj.core.groups.Tuple.tuple("TA0011", null));
    assertThat(AttackMatrix.fromRuleMetadata(List.of("nope"), List.of("T1071"), List.of(), "r")).isEmpty();
  }

  @Test
  void aTagRefusesIdsOfTheWrongShape() {
    assertThatThrownBy(() -> AttackTag.tactic("T1071", AttackTag.Source.CHECK, "x"))
        .isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> AttackTag.technique("TA0011", "TA0011", "x", AttackTag.Source.CHECK, "x"))
        .isInstanceOf(IllegalArgumentException.class);
    assertThat(Objects.requireNonNull(AttackTag.technique("TA0008", "T1021.002", "SMB/Windows Admin Shares",
        AttackTag.Source.CHECK, "x")).tacticName()).isEqualTo("Lateral Movement");
  }

  @Test
  void everyEnterpriseTacticARuleNamesIsKept_andOtherMatricesAreDropped() {
    // Two tactics, one technique: Exfiltration keeps a tactic-only tag.
    assertThat(AttackMatrix.fromRuleMetadata(List.of("TA0011", "TA0010"), List.of("T1041"), List.of(), "r"))
        .extracting(AttackTag::tacticId, AttackTag::techniqueId)
        .containsExactly(org.assertj.core.groups.Tuple.tuple("TA0011", "T1041"),
            org.assertj.core.groups.Tuple.tuple("TA0010", null));
    // No valid technique: the tactic stays.
    assertThat(AttackMatrix.fromRuleMetadata(List.of("TA0011"), List.of("T1071x"), List.of(), "r"))
        .singleElement().satisfies(t -> assertThat(t.techniqueId()).isNull());
    // A Mobile tactic isn't one any category shows.
    assertThat(AttackMatrix.fromRuleMetadata(List.of("TA0035"), List.of("T1430"), List.of(), "r")).isEmpty();
    assertThatThrownBy(() -> AttackTag.tactic("TA0035", AttackTag.Source.RULE, "r"))
        .isInstanceOf(IllegalArgumentException.class);
  }

  @Test
  void oneClassFoundEitherWayIsOneTag() {
    assertThat(AttackMatrix.forAlert(List.of(), null, "A Network Trojan was detected"))
        .isEqualTo(AttackMatrix.forAlert(List.of(), "trojan-activity", null));
  }
}
