package com.tracepcap.conversation.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.analysis.spi.IdsAlertLookup;
import com.tracepcap.analysis.spi.IdsRuleMetadata;
import com.tracepcap.common.attack.AttackTag;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** Conversations by ATT&CK id, through their alerts' tags (#1480). */
class AttackConversationFilterTest {

  private static final IdsRuleMetadata RULES = sid -> {
    if (sid == 1) return Optional.of(new IdsRuleMetadata.RuleInfo(true, null, List.of(
        AttackTag.technique("TA0008", "T1021.002", "SMB/Windows Admin Shares", AttackTag.Source.RULE, "rule metadata")), null));
    if (sid == 2) return Optional.of(new IdsRuleMetadata.RuleInfo(true, "STRRAT", List.of(), "command-and-control"));
    // One technique filed under two tactics.
    if (sid == 4) return Optional.of(new IdsRuleMetadata.RuleInfo(true, null, List.of(
        AttackTag.technique("TA0001", "T1078", "Valid Accounts", AttackTag.Source.RULE, "rule metadata"),
        AttackTag.technique("TA0004", "T1078", "Valid Accounts", AttackTag.Source.RULE, "rule metadata")), null));
    return Optional.empty();
  };

  private static final IdsAlertLookup ALERTS = new IdsAlertLookup() {
    public List<AnomalyFacts> anomaliesFor(UUID id) { return List.of(); }
    public List<IdsAlertFacts> forConversation(UUID id) { return List.of(); }
    public List<IdsAlertFacts> forFile(UUID id) { return List.of(); }
    @Override public List<SignatureCount> countsBySignature(UUID fileId) {
      return List.of(
          new SignatureCount(1, "ET EXPLOIT SMB admin share", null, 4),
          new SignatureCount(2, "ET MALWARE STRRAT CnC Checkin", "Malware Command and Control Activity Detected", 102),
          new SignatureCount(3, "ET INFO policy thing", "Potential Corporate Privacy Violation", 9),
          new SignatureCount(4, "ET POLICY valid account", null, 5));
    }
  };

  private final AttackConversationFilter filter = new AttackConversationFilter(ALERTS, RULES, null, null, null);

  @Test
  void aTacticOrTechniquePicksTheRulesTaggedWithIt() {
    assertThat(filter.sids(null, List.of("TA0011"))).containsExactly(2L);
    assertThat(filter.sids(null, List.of("T1021.002"))).containsExactly(1L);
    // A parent technique takes its sub-techniques.
    assertThat(filter.sids(null, List.of("T1021"))).containsExactly(1L);
    assertThat(filter.sids(null, List.of("TA0008", "TA0011"))).hasSize(2);
    // Nothing carries it: nothing, so the filter matches no conversation.
    assertThat(filter.sids(null, List.of("TA0040"))).isEmpty();
    assertThat(filter.alertLabels(null, java.util.Set.of())).isEmpty();
    // Ids typed in any case.
    assertThat(filter.sids(null, List.of(" ta0011 "))).containsExactly(2L);
  }

  /** Conversations store "<signature> (sid:<id> sev:<n>)": the label is matched by its sid. */
  @Test
  void theConversationsLabelsAreMatchedBySid() {
    var labels = List.of("ET MALWARE STRRAT CnC Checkin (sid:2 sev:1)", "ET INFO policy thing (sid:3 sev:3)",
        "ET MALWARE STRRAT CnC Checkin (sid:22 sev:1)", "no sid here");
    assertThat(AttackConversationFilter.labelsFor(java.util.Set.of(2L), labels))
        .containsExactly("ET MALWARE STRRAT CnC Checkin (sid:2 sev:1)");
  }

  @Test
  void theOptionsAreTheTacticsAndTechniquesPresent_inMatrixOrder() {
    assertThat(filter.options(null))
        .extracting(AttackConversationFilter.Option::id, AttackConversationFilter.Option::kind,
            AttackConversationFilter.Option::alerts)
        .containsExactly(
            org.assertj.core.groups.Tuple.tuple("TA0001", "TACTIC", 5L),
            org.assertj.core.groups.Tuple.tuple("T1078", "TECHNIQUE", 5L),
            org.assertj.core.groups.Tuple.tuple("TA0004", "TACTIC", 5L),
            // Listed under each tactic it's filed under.
            org.assertj.core.groups.Tuple.tuple("T1078", "TECHNIQUE", 5L),
            org.assertj.core.groups.Tuple.tuple("TA0008", "TACTIC", 4L),
            org.assertj.core.groups.Tuple.tuple("T1021.002", "TECHNIQUE", 4L),
            org.assertj.core.groups.Tuple.tuple("TA0011", "TACTIC", 102L));
  }
}
