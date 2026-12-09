package com.tracepcap.knowledge.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.analysis.spi.IdsAlertLookup.PairCount;
import com.tracepcap.analysis.spi.IdsRuleMetadata;
import com.tracepcap.common.attack.AttackTag;
import com.tracepcap.common.net.LocalityRules;
import com.tracepcap.knowledge.spi.Answer;
import com.tracepcap.knowledge.spi.Grade;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/** A STRRAT-shaped victim's flow: lookup, then C2, earliest first, on the internal host (#1478). */
class AttackFlowTest {

  private static final LocalDateTime T = LocalDateTime.of(2024, 7, 30, 14, 0);

  private static final IdsRuleMetadata RULES = sid -> {
    if (sid == 2030358L) return Optional.of(new IdsRuleMetadata.RuleInfo(true, "STRRAT", List.of(), "command-and-control"));
    if (sid == 2022082L) return Optional.of(new IdsRuleMetadata.RuleInfo(true, null, List.of(AttackTag.technique(
        "TA0007", "T1614", "System Location Discovery", AttackTag.Source.RULE, "rule metadata")), "external-ip-check"));
    return Optional.empty();
  };

  @Test
  void theVictimsStepsInTimeOrder_onTheInternalSide() {
    var pairs = List.of(
        new PairCount(2030358L, "ET MALWARE STRRAT CnC Checkin", "Malware Command and Control Activity Detected",
            "10.7.10.47", "141.98.10.79", T.plusMinutes(3).plusSeconds(52), T.plusMinutes(101), 102),
        new PairCount(2022082L, "ET INFO External IP Lookup ip-api.com", "Device Retrieving External IP Address Detected",
            "10.7.10.47", "208.95.112.1", T.plusMinutes(3).plusSeconds(40), T.plusMinutes(3).plusSeconds(41), 2),
        // An alert with no tag at all adds nothing.
        new PairCount(9L, "LOCAL", "Potential Corporate Privacy Violation", "10.7.10.47", "1.1.1.1", T, T, 1));
    Answer download = new Answer("downloads", "10.7.10.47 downloaded invoice.jar", Grade.MEASURED, List.of(), List.of(),
        Map.of("host", "10.7.10.47", "firstSeen", "2024-07-30T14:02:14"));

    var flows = AttackFlow.build(List.of(download), pairs, List.of(), RULES, LocalityRules.RFC_ONLY);

    assertThat(flows).extracting(AttackFlow.HostFlow::ip).containsExactly("10.7.10.47");
    var steps = flows.get(0).steps();
    assertThat(steps).extracting(s -> s.tag().tacticId()).containsExactly("TA0011", "TA0007", "TA0011");
    assertThat(steps.get(0).tag().techniqueId()).isEqualTo("T1105"); // the download, 14:02:14
    assertThat(steps.get(1).tag().techniqueId()).isEqualTo("T1614");
    assertThat(steps.get(1).peer()).isEqualTo("208.95.112.1");
    assertThat(steps.get(2).count()).isEqualTo(102);
    assertThat(steps.get(2).last()).isEqualTo(T.plusMinutes(101));
    assertThat(flows.get(0).tactics()).containsExactly("TA0011", "TA0007");
  }

  @Test
  void anAlertBetweenTwoOutsideHostsBelongsToBoth() {
    var pairs = List.of(new PairCount(2030358L, "ET MALWARE STRRAT CnC Checkin", null,
        "198.51.100.1", "203.0.113.9", T, T, 4));
    var flows = AttackFlow.build(List.of(), pairs, List.of(), RULES, LocalityRules.RFC_ONLY);
    assertThat(flows).extracting(AttackFlow.HostFlow::ip).containsExactlyInAnyOrder("198.51.100.1", "203.0.113.9");
  }

  @Test
  void repeatsMergeIntoOneStepSpanningBoth() {
    Answer a1 = new Answer("remote-access", "AnyDesk", Grade.MEASURED, List.of(), List.of(),
        Map.of("host", "10.0.0.5", "tool", "AnyDesk", "firstSeen", "2024-07-30T15:00:00"));
    Answer a2 = new Answer("remote-access", "AnyDesk", Grade.MEASURED, List.of(), List.of(),
        Map.of("host", "10.0.0.5", "tool", "AnyDesk", "firstSeen", "2024-07-30T14:00:00"));
    var step = AttackFlow.build(List.of(a1, a2), List.of(), List.of(), RULES, LocalityRules.RFC_ONLY).get(0).steps().get(0);
    assertThat(step.count()).isEqualTo(2);
    assertThat(step.first()).isEqualTo(T);
    assertThat(step.last()).isEqualTo(T.plusHours(1));
  }

  /** A C2 answer names the server; its step goes to the internal host that talked to it. */
  @Test
  void aC2ChecksStepGoesToTheVictimNotTheServer() {
    Answer c2 = new Answer("c2", "141.98.10.79 — C2 for STRRAT", Grade.MEASURED, List.of(), List.of(),
        Map.of("address", "141.98.10.79"));
    var endpoints = List.of(new com.tracepcap.analysis.spi.IdsAlertLookup.AlertEndpoints(
        "10.7.10.47", 50123, "141.98.10.79", 12132));
    var flows = AttackFlow.build(List.of(c2), List.of(), endpoints, RULES, LocalityRules.RFC_ONLY);
    assertThat(flows).extracting(AttackFlow.HostFlow::ip).containsExactly("10.7.10.47");
    var step = flows.get(0).steps().get(0);
    assertThat(step.tag().techniqueId()).isEqualTo("T1571");
    assertThat(step.peer()).isEqualTo("141.98.10.79");
  }

  /** A tag an analyst dismissed leaves the flow too (#1481). */
  @Test
  void aDismissedTagLeavesTheFlow() {
    var pairs = List.of(new PairCount(2022082L, "ET INFO External IP Lookup ip-api.com", null,
        "10.7.10.47", "208.95.112.1", T, T, 2));
    var calls = List.of(new com.tracepcap.common.attack.AttackCalls.Call("TA0007", "T1614", null, false, "our updater", "bob"));
    assertThat(AttackFlow.build(List.of(), pairs, List.of(), RULES, LocalityRules.RFC_ONLY, calls)).isEmpty();
    assertThat(AttackFlow.build(List.of(), pairs, List.of(), RULES, LocalityRules.RFC_ONLY)).hasSize(1);
  }
}
