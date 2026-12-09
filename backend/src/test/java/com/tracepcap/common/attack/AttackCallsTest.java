package com.tracepcap.common.attack;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

/** An analyst's ATT&CK calls (#1481): additions and dismissals, kept apart. */
class AttackCallsTest {

  @Test
  void readsEachQuestionsCalls_andIgnoresMalformedOnes() {
    var added = AttackCalls.parse(AttackCalls.ADDED, "TA0011:T1071", "Application Layer Protocol", "HTTP beacon", "alice");
    assertThat(added.added()).isTrue();
    assertThat(added.techniqueName()).isEqualTo("Application Layer Protocol");
    var dismissed = AttackCalls.parse(AttackCalls.DISMISSED, "TA0043:-", "DISMISSED", "a test scan", "bob");
    assertThat(dismissed.added()).isFalse();
    assertThat(dismissed.techniqueId()).isNull();
    assertThat(AttackCalls.parse(AttackCalls.DISMISSED, "TA0035:T1430", "DISMISSED", null, null)).isNull();
    assertThat(AttackCalls.parse(AttackCalls.DISMISSED, "TA0011:nope", "DISMISSED", null, null)).isNull();
    assertThat(AttackCalls.parse("host-identity", "TA0011:T1071", "x", null, null)).isNull();
    assertThat(AttackCalls.key("TA0011", null)).isEqualTo("TA0011:-");
  }

  @Test
  void aDismissalCoversTheMachinesTagsNeverAnAnalystsAddition() {
    var calls = List.of(new AttackCalls.Call("TA0011", "T1071", null, false, "vendor traffic", "bob"));
    assertThat(AttackCalls.dismisses(calls,
        AttackTag.technique("TA0011", "T1071", "x", AttackTag.Source.RULE, "rule metadata"))).isTrue();
    assertThat(AttackCalls.dismisses(calls,
        AttackTag.technique("TA0011", "T1071", "x", AttackTag.Source.ANALYST, "alice"))).isFalse();
    // A technique dismissal doesn't cover the tactic-only tag.
    assertThat(AttackCalls.dismisses(calls,
        AttackTag.tactic("TA0011", AttackTag.Source.RULE_CLASS, "command-and-control"))).isFalse();
  }
}
