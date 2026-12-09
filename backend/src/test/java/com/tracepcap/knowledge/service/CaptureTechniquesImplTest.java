package com.tracepcap.knowledge.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.common.attack.AttackTag;
import com.tracepcap.monitor.spi.CaptureTechniques.SeenTechnique;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** A capture's techniques for Monitor (#1482): one per technique, tactic-only tags left out. */
class CaptureTechniquesImplTest {

  private static AttackTagging.TechniqueEvidence tag(String tactic, String technique, String name, AttackTag.Source src) {
    return new AttackTagging.TechniqueEvidence(new AttackTag(tactic, null, technique, name, src, "x"), 1, "", Map.of());
  }

  @Test
  void oneEntryPerTechnique_withEveryTacticItFallsUnder() {
    var ta0011 = new CategoryCoverage.CategoryStatus(null, null, false, null, List.of(),
        List.of(tag("TA0011", "T1071", null, AttackTag.Source.DETECTION_RULE),
            tag("TA0011", null, null, AttackTag.Source.RULE_CLASS)), List.of());
    var ta0010 = new CategoryCoverage.CategoryStatus(null, null, false, null, List.of(),
        List.of(tag("TA0010", "T1071", "Application Layer Protocol", AttackTag.Source.RULE)), List.of());
    assertThat(CaptureTechniquesImpl.fromTactics(List.of(ta0011, ta0010)))
        .containsExactly(new SeenTechnique("T1071", List.of("TA0011", "TA0010"), "Application Layer Protocol"));
  }
}
