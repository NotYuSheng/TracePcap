package com.tracepcap.signatures.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.tracepcap.common.exception.FieldValidationException;
import com.tracepcap.signatures.dto.DetectionRuleRequest;
import com.tracepcap.signatures.dto.DetectionRuleRequest.Match;
import com.tracepcap.signatures.dto.DetectionRuleRequest.PayloadPattern;
import com.tracepcap.signatures.dto.DetectionRuleRequest.RegexPattern;
import java.util.List;
import org.junit.jupiter.api.Test;

/** The rule shape (#925): validation messages, and the YAML format round-trips. */
class RuleCodecTest {

  private static DetectionRuleRequest.DetectionRuleRequestBuilder rule() {
    return DetectionRuleRequest.builder().name("r").severity("high");
  }

  @Test
  void aRuleNeedsAtLeastOneCriterion() {
    assertThat(RuleCodec.validate(rule().build())).containsKey("match");
    assertThat(RuleCodec.validate(rule().match(new Match()).build())).containsKey("match");
    assertThat(RuleCodec.validate(rule().match(Match.builder().dstPort(4444).build()).build())).isEmpty();
  }

  @Test
  void eachFieldIsCheckedWithAMessageForIt() {
    var errors =
        RuleCodec.validate(
            rule()
                .severity("urgent")
                .match(Match.builder().ip("example.com").cidr("10.0.0.0/33").srcPort(70000).ja3("abc").build())
                .payloadContains(List.of(PayloadPattern.builder().hex("4g").build(), new PayloadPattern()))
                .payloadRegex(List.of(RegexPattern.builder().pattern("(unclosed").build()))
                .build());
    assertThat(errors)
        .containsKeys(
            "severity", "match.ip", "match.cidr", "match.srcPort", "match.ja3",
            "payloadContains[0].hex", "payloadContains[1]", "payloadRegex[0].pattern");
    assertThat(errors.get("payloadRegex[0].pattern")).startsWith("Not a valid regular expression");
  }

  @Test
  void ipv6AndHexFormattingAreAccepted() {
    var r =
        rule()
            .match(Match.builder().ip("2001:db8::1").cidr("2001:db8::/32").build())
            .payloadContains(List.of(PayloadPattern.builder().hex("0x48:54 54-50").build()))
            .build();
    assertThat(RuleCodec.validate(r)).isEmpty();
  }

  @Test
  void readsAnOldSignaturesFile_andWritesTheSameRulesBack() {
    String old =
        """
        signatures:
          - name: c2_beacon
            description: Beacon to known C2
            severity: CRITICAL
            match:
              cidr: 203.0.113.0/24
              dstPort: "4444"
            payload_regex:
              - pattern: "beacon-[0-9]+"
                case_insensitive: true
            match_all: true
            device_type: "C2 Server"
          - description: no name, ignored by the old matcher
            match: {ip: 1.2.3.4}
        """;
    var parsed = RuleCodec.parseYaml(old);
    assertThat(parsed).hasSize(2);
    var r = parsed.get(0);
    assertThat(r.rule().getSeverity()).isEqualTo("critical");
    assertThat(r.rule().getMatch().getDstPort()).isEqualTo(4444);
    assertThat(r.rule().getPayloadRegex().get(0).isCaseInsensitive()).isTrue();
    assertThat(r.rule().isMatchAll()).isTrue();
    assertThat(r.deviceType()).isEqualTo("C2 Server");
    assertThat(parsed.get(1).rule().getName()).isNull();

    // An old file's device_type has no weight; exported, it's a classification hint with the
    // strong legacy weight (#926), which reads back into the rule itself.
    assertThat(r.rule().getDeviceType()).isNull();
    String exported = RuleCodec.formatYaml(List.of(RuleCodec.toYamlMap(r.rule(), r.deviceType())), "# h\n");
    assertThat(exported).contains("device_type_weight: 80");
    var again = RuleCodec.parseYaml(exported).get(0);
    assertThat(again.rule().getDeviceType()).isEqualTo("C2 Server");
    assertThat(again.rule().getDeviceTypeWeight()).isEqualTo(80);
    again.rule().setDeviceType(null);
    again.rule().setDeviceTypeWeight(null);
    assertThat(again.rule()).isEqualTo(r.rule());
  }

  @Test
  void anUnparseablePortFailsValidationInsteadOfWideningTheRule() {
    var parsed = RuleCodec.parseYaml("signatures:\n  - name: x\n    match: {dstPort: http}\n");
    assertThat(RuleCodec.validate(parsed.get(0).rule())).containsKey("match.dstPort");
  }

  @Test
  void aDisabledRuleRoundTripsAsDisabled() {
    var r = rule().enabled(false).match(Match.builder().app("TOR").build()).build();
    String yaml = RuleCodec.formatYaml(List.of(RuleCodec.toYamlMap(r, null)), "");
    assertThat(yaml).contains("enabled: false");
    assertThat(RuleCodec.parseYaml(yaml).get(0).rule().isEnabled()).isFalse();
  }

  @Test
  void notYamlOrNotARulesFileIsAFieldError() {
    assertThatThrownBy(() -> RuleCodec.parseYaml("signatures: [unclosed"))
        .isInstanceOf(FieldValidationException.class);
    assertThatThrownBy(() -> RuleCodec.parseYaml("- just a list"))
        .isInstanceOfSatisfying(
            FieldValidationException.class, e -> assertThat(e.getErrors()).containsKey("content"));
    assertThat(RuleCodec.parseYaml("")).isEmpty();
    assertThat(RuleCodec.parseYaml("signatures:\n")).isEmpty();
  }

  @Test
  void theRepositorysSampleRulesFileImportsCleanly() throws Exception {
    // docs/sample-files.rst tells people to import it; it must pass the editor's validation.
    String sample = java.nio.file.Files.readString(java.nio.file.Path.of("..", "signatures.sample.yml"));
    var parsed = RuleCodec.parseYaml(sample);
    assertThat(parsed).isNotEmpty();
    for (var p : parsed) {
      assertThat(RuleCodec.validate(p.rule())).as(p.rule().getName()).isEmpty();
    }
  }

  /** A rule can name the ATT&CK tactic and technique its matches show (#1481). */
  @Test
  void attackTagsAreValidated_andRoundTripThroughTheFile() {
    var base = rule().match(Match.builder().dstPort(4444).build());
    assertThat(RuleCodec.validate(base.attackTacticId("ta0011").attackTechniqueId("t1071").build())).isEmpty();
    assertThat(RuleCodec.validate(base.attackTacticId("TA0099").attackTechniqueId(null).build()))
        .containsKey("attackTacticId");
    assertThat(RuleCodec.validate(base.attackTacticId(null).attackTechniqueId("T1071").build()))
        .containsKey("attackTechniqueId");
    assertThat(RuleCodec.validate(base.attackTacticId("TA0011").attackTechniqueId("1071").build()))
        .containsKey("attackTechniqueId");

    var yaml = RuleCodec.formatYaml(List.of(RuleCodec.toYamlMap(
        base.attackTacticId("TA0011").attackTechniqueId("T1071").build(), null)), "");
    assertThat(yaml).contains("attack_tactic: TA0011").contains("attack_technique: T1071");
    var parsed = RuleCodec.parseYaml(yaml).get(0).rule();
    assertThat(parsed.getAttackTacticId()).isEqualTo("TA0011");
    assertThat(parsed.getAttackTechniqueId()).isEqualTo("T1071");
  }
}
