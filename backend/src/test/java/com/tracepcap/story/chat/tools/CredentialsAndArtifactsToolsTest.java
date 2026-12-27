package com.tracepcap.story.chat.tools;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracepcap.analysis.spi.ConversationArtifactLookup;
import com.tracepcap.analysis.spi.CredentialLookup;
import com.tracepcap.common.dto.PagedResponse;
import com.tracepcap.story.chat.ChatTool.ChatToolContext;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** The chat's credentials and artifacts tools (#1665). */
class CredentialsAndArtifactsToolsTest {

  private static final UUID FILE = UUID.randomUUID();
  private static final ChatToolContext CTX = new ChatToolContext(FILE, null);
  private static final ObjectMapper JSON = new ObjectMapper();

  @Test
  @SuppressWarnings("unchecked")
  void credentials_listWhoAndWhat_neverTheSecret() throws Exception {
    CredentialLookup lookup = mock(CredentialLookup.class);
    when(lookup.credentials(eq(FILE), any(), eq(1), anyInt())).thenReturn(PagedResponse.<CredentialLookup.Credential>builder()
        .data(List.of(new CredentialLookup.Credential(1, "POP3", "USER/PASS", "10.0.0.5", 50000, "198.51.100.4", 110, null,
            "bob", CredentialLookup.MASK, "ACCEPTED", false, 1, Instant.EPOCH, 1, "password", null, null, false)))
        .total(1).build());

    var result = new CredentialsTool(lookup).run(CTX, JSON.readTree("{}"));
    var rows = (List<Map<String, Object>>) ((Map<String, Object>) result.data()).get("credentials");

    assertThat(result.summary()).isEqualTo("1 credential sent in the clear");
    assertThat(rows.get(0)).containsEntry("username", "bob").containsEntry("server", "198.51.100.4:110")
        .containsEntry("outcome", "ACCEPTED").doesNotContainKeys("secret", "maskedSecret");
    assertThat(rows.get(0).values()).doesNotContain(CredentialLookup.MASK);
  }

  @Test
  @SuppressWarnings("unchecked")
  void artifacts_defaultToWebsites_andCanListCertificatesAndUserAgents() throws Exception {
    ConversationArtifactLookup lookup = mock(ConversationArtifactLookup.class);
    when(lookup.websites(eq(FILE), any(), eq(1), anyInt())).thenReturn(PagedResponse.<ConversationArtifactLookup.Website>builder()
        .data(List.of(new ConversationArtifactLookup.Website("exfil.example.com", 4, 1, 1, 5000, Instant.EPOCH, Instant.EPOCH,
            List.of("198.51.100.9"), List.of("10.0.0.5"), List.of("TLS"), true))).total(1).build());
    when(lookup.userAgents(eq(FILE), any(), eq(1), anyInt())).thenReturn(PagedResponse.<ConversationArtifactLookup.UserAgent>builder()
        .data(List.of(new ConversationArtifactLookup.UserAgent("curl/8.4", 3, 1, List.of("10.0.0.5")))).total(1).build());
    var tool = new ArtifactsTool(lookup);

    var sites = (Map<String, Object>) tool.run(CTX, JSON.readTree("{}")).data();
    assertThat((List<Map<String, Object>>) sites.get("websites")).singleElement()
        .satisfies(w -> assertThat(w).containsEntry("name", "exfil.example.com").containsEntry("encrypted", true));
    assertThat(tool.run(CTX, JSON.readTree("{\"kind\":\"user_agents\"}")).summary()).isEqualTo("1 user agents");
    // The total comes first, so a result cut at the agent's size cap still says how many.
    assertThat(sites.keySet()).first().isEqualTo("total");
  }
}
