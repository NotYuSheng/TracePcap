package com.tracepcap.knowledge.question;

import com.tracepcap.analysis.spi.ConversationLookup;
import com.tracepcap.analysis.spi.ConversationLookup.ConversationFacts;
import com.tracepcap.common.net.LocalityRules;
import com.tracepcap.knowledge.contributor.BeaconingContributor;
import com.tracepcap.knowledge.spi.Answer;
import com.tracepcap.knowledge.spi.CaseKnowledgeBuilder;
import com.tracepcap.knowledge.spi.KnowledgeContext;
import java.util.List;
import java.util.UUID;

/** The beaconing question's answers over some conversations, for tests in other packages. */
public final class BeaconingQuestionAccess {

  private BeaconingQuestionAccess() {}

  public static List<Answer> answers(List<ConversationFacts> convs, UUID file) {
    ConversationLookup lookup = org.mockito.Mockito.mock(ConversationLookup.class);
    org.mockito.Mockito.when(lookup.conversationFacts(file)).thenReturn(convs);
    CaseKnowledgeBuilder board = new CaseKnowledgeBuilder(file);
    new BeaconingContributor().contribute(KnowledgeContext.of(file, lookup, null, LocalityRules.RFC_ONLY), board);
    return new BeaconingQuestion().answer(board.build());
  }
}
