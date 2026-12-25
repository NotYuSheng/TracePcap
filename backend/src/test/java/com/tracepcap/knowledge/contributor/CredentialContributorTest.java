package com.tracepcap.knowledge.contributor;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.tracepcap.analysis.spi.CredentialLookup;
import com.tracepcap.analysis.spi.CredentialLookup.Credential;
import com.tracepcap.common.dto.PagedResponse;
import com.tracepcap.common.net.LocalityRules;
import com.tracepcap.knowledge.spi.CaseKnowledgeBuilder;
import com.tracepcap.knowledge.spi.EntityRef;
import com.tracepcap.knowledge.spi.KnowledgeContext;
import com.tracepcap.knowledge.spi.Severity;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** Cleartext credentials reach the board as findings, never with their secret (#1665). */
class CredentialContributorTest {

  private static final UUID FILE = UUID.randomUUID();

  private static Credential cred(String protocol, String user, String outcome, String kind, String hashType, boolean anon) {
    return new Credential(1, protocol, "USER/PASS", "10.0.0.5", 50000, "203.0.113.9", 21, null, user,
        CredentialLookup.MASK, outcome, anon, 10, Instant.EPOCH, 2, kind, hashType, null, false);
  }

  @Test
  void eachCredential_isAFinding_withWhoWhatAndWhetherItWorked_butNoSecret() {
    CredentialLookup lookup = mock(CredentialLookup.class);
    when(lookup.credentials(org.mockito.ArgumentMatchers.eq(FILE), isNull(), org.mockito.ArgumentMatchers.eq(1), anyInt()))
        .thenReturn(PagedResponse.<Credential>builder().data(List.of(
            cred("FTP", "bob", "ACCEPTED", "password", null, false),
            cred("SMB", "anna", "UNKNOWN", "hash", "NetNTLMv2", false),
            cred("FTP", "anonymous", "ACCEPTED", "password", null, true))).total(3).build());
    CaseKnowledgeBuilder board = new CaseKnowledgeBuilder(FILE);

    new CredentialContributor(lookup).contribute(KnowledgeContext.of(FILE, null, null, LocalityRules.RFC_ONLY), board);
    var findings = board.build().findingsOfCategory(CredentialContributor.CATEGORY);

    assertThat(findings).hasSize(3);
    assertThat(findings.get(0).summary())
        .isEqualTo("10.0.0.5 sent a FTP login for bob to 203.0.113.9:21 in the clear (accepted), 2 times");
    assertThat(findings.get(0).severity()).isEqualTo(Severity.HIGH);
    assertThat(findings.get(0).concerns()).containsExactly(EntityRef.host("10.0.0.5"), EntityRef.external("203.0.113.9"));
    assertThat(findings.get(1).summary()).startsWith("10.0.0.5 sent a NetNTLMv2 hash for anna");
    assertThat(findings.get(2).severity()).isEqualTo(Severity.INFO);
    // No secret and no mask anywhere on the board.
    findings.forEach(f -> {
      assertThat(f.attributes().values()).doesNotContain(CredentialLookup.MASK);
      assertThat(f.summary()).doesNotContain(CredentialLookup.MASK);
      assertThat(f.attributes()).doesNotContainKeys("secret", "maskedSecret");
    });
  }
}
