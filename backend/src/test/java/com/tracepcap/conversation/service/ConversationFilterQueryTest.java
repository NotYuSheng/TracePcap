package com.tracepcap.conversation.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

import java.util.UUID;
import org.junit.jupiter.api.Test;

/** A stored conversations-page query reads back as the same filters (#1485). */
class ConversationFilterQueryTest {

  private final ConversationFilterQuery query = new ConversationFilterQuery(mock(AttackConversationFilter.class));

  @Test
  void readsWhatThePageSends() {
    var p = query.fromQuery(UUID.randomUUID(), "?srcIp=10.0.0.5&protocols=TCP%2CUDP&port=443&hasRisks=true&payloadContains=a%26b");
    assertThat(p.getSrcIp()).isEqualTo("10.0.0.5");
    assertThat(p.getProtocols()).containsExactly("TCP", "UDP");
    assertThat(p.getPort()).isEqualTo(443);
    assertThat(p.getHasRisks()).isTrue();
    assertThat(p.getPayloadContains()).isEqualTo("a&b");
  }

  @Test
  void refusesWhatItDoesntKnow() {
    assertThatThrownBy(() -> ConversationFilterQuery.parse("fileId=x")).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> ConversationFilterQuery.parse("port=http")).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> ConversationFilterQuery.parse("hasRisks=maybe")).isInstanceOf(IllegalArgumentException.class);
    assertThat(ConversationFilterQuery.parse("")).isEmpty();
  }
}
