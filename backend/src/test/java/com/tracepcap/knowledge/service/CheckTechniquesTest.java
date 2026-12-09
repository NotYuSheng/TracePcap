package com.tracepcap.knowledge.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.common.attack.AttackTag;
import com.tracepcap.knowledge.spi.Answer;
import com.tracepcap.knowledge.spi.Grade;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.assertj.core.groups.Tuple;
import org.junit.jupiter.api.Test;

/** What each check shows in ATT&CK terms: a technique only when the answer holds it (#1477). */
class CheckTechniquesTest {

  private static Answer answer(String question, Map<String, Object> attrs) {
    return new Answer(question, "headline", Grade.INFERRED, List.of(), List.of(), attrs);
  }

  @Test
  void aC2OnAnOddPortIsNonStandardPort_onAServicePortTheTacticOnly() {
    var odd = CheckTechniques.of(answer("c2", Map.of("address", "141.98.10.79")), ip -> Set.of(12132));
    assertThat(odd).singleElement().satisfies(t -> {
      assertThat(t.techniqueId()).isEqualTo("T1571");
      assertThat(t.tacticId()).isEqualTo("TA0011");
      assertThat(t.source()).isEqualTo(AttackTag.Source.CHECK);
      assertThat(t.basis()).isEqualTo("c2: port 12132");
    });
    var https = CheckTechniques.of(answer("c2", Map.of("address", "1.2.3.4")), ip -> Set.of(443));
    assertThat(https).singleElement().satisfies(t -> assertThat(t.techniqueId()).isNull());
  }

  @Test
  void aServiceStartedOnAnotherHostIsLateralMovementAndExecution() {
    var tags = CheckTechniques.of(
        answer("lateral-movement", Map.of("techniques", List.of("remote-service"))), ip -> Set.of());
    assertThat(tags).extracting(AttackTag::tacticId, AttackTag::techniqueId).containsExactly(
        Tuple.tuple("TA0008", "T1021.002"), Tuple.tuple("TA0002", "T1569.002"));
  }

  @Test
  void dcSyncIsCredentialAccess() {
    assertThat(CheckTechniques.of(answer("lateral-movement", Map.of("techniques", List.of("dcsync"))), ip -> Set.of()))
        .extracting(AttackTag::tacticId, AttackTag::techniqueId).containsExactly(Tuple.tuple("TA0006", "T1003.006"));
  }

  @Test
  void kerberosRemoteAccessAndDownloadsNameTheirTechniques() {
    assertThat(CheckTechniques.of(answer("kerberos-attack", Map.of("technique", "password-guessing")), ip -> Set.of()))
        .extracting(AttackTag::techniqueId).containsExactly("T1110");
    assertThat(CheckTechniques.of(answer("remote-access", Map.of("tool", "AnyDesk")), ip -> Set.of()))
        .singleElement().satisfies(t -> {
          assertThat(t.techniqueId()).isEqualTo("T1219");
          assertThat(t.basis()).isEqualTo("remote-access: AnyDesk");
        });
    assertThat(CheckTechniques.of(answer("downloads", Map.of()), ip -> Set.of()))
        .extracting(AttackTag::techniqueId).containsExactly("T1105");
  }

  @Test
  void aTransferClaimsTheTacticOnly_andWhoQuestionsClaimNothing() {
    assertThat(CheckTechniques.of(answer("data-transfer", Map.of()), ip -> Set.of())).singleElement()
        .satisfies(t -> {
          assertThat(t.tacticId()).isEqualTo("TA0010");
          assertThat(t.techniqueId()).isNull();
        });
    assertThat(CheckTechniques.of(answer("victim", Map.of()), ip -> Set.of())).isEmpty();
    assertThat(CheckTechniques.of(answer("malware", Map.of()), ip -> Set.of())).isEmpty();
  }

  @Test
  void aDecoysC2sAreTaggedByTheirPortsToo() {
    var tags = CheckTechniques.of(answer("honeypot-c2", Map.of("c2", List.of("198.51.100.7"))),
        ip -> "198.51.100.7".equals(ip) ? Set.of(4444) : Set.of());
    assertThat(tags).singleElement().satisfies(t -> assertThat(t.techniqueId()).isEqualTo("T1571"));
  }
}
