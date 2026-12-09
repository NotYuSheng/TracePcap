package com.tracepcap.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.analysis.spi.IdsRuleMetadata.RuleInfo;
import org.junit.jupiter.api.Test;

/** Rule lines as they appear in ET Open (trimmed to the keywords that matter here). */
class SuricataRuleMetadataIndexTest {

  @Test
  void readsTheMalwareFamilyTag_withUnderscoresAsSpaces() {
    assertThat(SuricataRuleMetadataIndex.parseLine(
            "alert http $HOME_NET any -> $EXTERNAL_NET any (msg:\"ET MALWARE Lumma Stealer Victim Fingerprinting Activity\"; "
                + "metadata:attack_target Client_Endpoint, malware_family Lumma_Stealer, signature_severity Critical; sid:2066606; rev:1;)"))
        .isEqualTo(new RuleInfo(true, "Lumma Stealer"));
  }

  @Test
  void aRuleWithMetadataButNoFamily_namesNone() {
    assertThat(SuricataRuleMetadataIndex.parseLine(
            "alert http any any -> any any (msg:\"ET MALWARE W32/Badspace.Backdoor CnC Activity (POST)\"; "
                + "metadata:attack_target Client_Endpoint, signature_severity Major; sid:2052558; rev:1;)"))
        .isEqualTo(new RuleInfo(true, null));
  }

  @Test
  void commentsAndDisabledRulesAreSkipped_andRulesWithoutMetadataSaySo() {
    assertThat(SuricataRuleMetadataIndex.parseLine("# a comment")).isNull();
    assertThat(SuricataRuleMetadataIndex.parseLine("#alert tcp any any -> any any (msg:\"x\"; sid:1;)")).isNull();
    assertThat(SuricataRuleMetadataIndex.parseLine("alert tcp any any -> any any (msg:\"x\"; sid:1;)"))
        .isEqualTo(new RuleInfo(false, null));
  }

  /** ET's ip-api.com rule as shipped (trimmed): one tactic, one technique, and its class. */
  @Test
  void readsTheRulesOwnAttackTagsAndItsClass() {
    RuleInfo r = SuricataRuleMetadataIndex.parseLine(
        "alert http $HOME_NET any -> $EXTERNAL_NET any (msg:\"ET INFO External IP Lookup ip-api.com\"; "
            + "classtype:external-ip-check; sid:2022082; rev:6; metadata:attack_target Client_Endpoint, "
            + "confidence High, signature_severity Informational, mitre_tactic_id TA0007, mitre_tactic_name Discovery, "
            + "mitre_technique_id T1614, mitre_technique_name System_Location_Discovery;)");
    assertThat(r.classtype()).isEqualTo("external-ip-check");
    assertThat(r.attack()).containsExactly(com.tracepcap.common.attack.AttackTag.technique(
        "TA0007", "T1614", "System Location Discovery", com.tracepcap.common.attack.AttackTag.Source.RULE,
        "rule metadata"));
    assertThat(r.attack().get(0).tacticName()).isEqualTo("Discovery");
  }

  /** ET's STRRAT check-in rule carries no ATT&CK tag: its class gives the tactic, and no technique. */
  @Test
  void anUntaggedRuleGetsItsClasssTacticOnly() {
    RuleInfo r = SuricataRuleMetadataIndex.parseLine(
        "alert tcp $HOME_NET any -> $EXTERNAL_NET any (msg:\"ET MALWARE STRRAT CnC Checkin\"; "
            + "classtype:command-and-control; sid:2030358; rev:2; metadata:attack_target Client_Endpoint, "
            + "malware_family STRRAT, signature_severity Major;)");
    assertThat(r.attack()).isEmpty();
    assertThat(r.malwareFamily()).isEqualTo("STRRAT");
    assertThat(r.attackFor("Malware Command and Control Activity Detected")).singleElement().satisfies(tag -> {
      assertThat(tag.tacticId()).isEqualTo("TA0011");
      assertThat(tag.techniqueId()).isNull();
      assertThat(tag.source()).isEqualTo(com.tracepcap.common.attack.AttackTag.Source.RULE_CLASS);
      assertThat(tag.basis()).isEqualTo("command-and-control");
    });
  }

  @Test
  void twoTacticsPairWithTheirTechniques() {
    var tags = SuricataRuleMetadataIndex.attackTags(
        "mitre_tactic_id TA0001, mitre_tactic_name Initial_Access, mitre_tactic_id TA0011, "
            + "mitre_tactic_name Command_And_Control, mitre_technique_id T1189, mitre_technique_name Drive_by_Compromise, "
            + "mitre_technique_id T1071, mitre_technique_name Application_Layer_Protocol");
    assertThat(tags).extracting(com.tracepcap.common.attack.AttackTag::tacticId, com.tracepcap.common.attack.AttackTag::techniqueId)
        .containsExactly(org.assertj.core.groups.Tuple.tuple("TA0001", "T1189"),
            org.assertj.core.groups.Tuple.tuple("TA0011", "T1071"));
  }
}
