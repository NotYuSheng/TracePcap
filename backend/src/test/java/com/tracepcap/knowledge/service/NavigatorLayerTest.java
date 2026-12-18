package com.tracepcap.knowledge.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.common.attack.AttackTag;
import com.tracepcap.knowledge.spi.Category;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The capture's techniques as an ATT&CK Navigator layer (#1480). */
class NavigatorLayerTest {

  private static AttackTagging.TechniqueEvidence ev(AttackTag tag, int n, String evidence) {
    return new AttackTagging.TechniqueEvidence(tag, n, evidence, Map.of());
  }

  @Test
  void techniquesAreScoredByEvidence_tacticOnlyTagsGoInTheDescription() {
    var c2 = new CategoryCoverage.CategoryStatus(Category.COMMAND_AND_CONTROL, CategoryCoverage.Status.ANSWERED,
        false, null, List.of(), List.of(
            ev(AttackTag.technique("TA0011", "T1571", "Non-Standard Port", AttackTag.Source.CHECK, "c2: port 12132"), 1,
                "141.98.10.79 — C2"),
            ev(AttackTag.tactic("TA0011", AttackTag.Source.RULE_CLASS, "command-and-control"), 102,
                "102 alerts: ET MALWARE STRRAT CnC Checkin")));
    var discovery = new CategoryCoverage.CategoryStatus(Category.DISCOVERY, CategoryCoverage.Status.OPEN, true,
        null, List.of(), List.of(ev(AttackTag.technique("TA0007", "T1614", "System Location Discovery",
            AttackTag.Source.RULE, "rule metadata"), 2, "2 alerts: ip-api.com")));

    var layer = NavigatorLayer.of("strrat.pcap", List.of(discovery, c2));

    assertThat(layer.domain()).isEqualTo("enterprise-attack");
    assertThat(layer.versions()).containsEntry("layer", "4.5");
    assertThat(layer.techniques()).extracting(NavigatorLayer.Technique::techniqueID, NavigatorLayer.Technique::tactic,
            NavigatorLayer.Technique::score)
        .containsExactly(
            org.assertj.core.groups.Tuple.tuple("T1614", "discovery", 2),
            org.assertj.core.groups.Tuple.tuple("T1571", "command-and-control", 1));
    assertThat(layer.techniques().get(1).comment()).isEqualTo("TracePcap check c2: port 12132: 141.98.10.79 — C2");
    assertThat(layer.description()).contains("Command and Control (IDS rule class command-and-control: 102 alerts");
    assertThat(layer.gradient()).containsEntry("maxValue", 2);
  }
}
