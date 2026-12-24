package com.tracepcap.knowledge.contributor;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.tracepcap.analysis.spi.ConversationLookup;
import com.tracepcap.analysis.spi.ConversationLookup.ConversationFacts;
import com.tracepcap.analysis.spi.ConversationLookup.Findings;
import com.tracepcap.analysis.spi.ConversationLookup.FlowIdentity;
import com.tracepcap.analysis.spi.ConversationLookup.TlsFacts;
import com.tracepcap.common.net.LocalityRules;
import com.tracepcap.knowledge.question.BeaconingQuestionAccess;
import com.tracepcap.knowledge.spi.CaseKnowledgeBuilder;
import com.tracepcap.knowledge.spi.Finding;
import com.tracepcap.knowledge.spi.KnowledgeContext;
import com.tracepcap.knowledge.spi.Severity;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** Beaconing (#375): a steady rhythm to one server outside, not people's browsing. */
class BeaconingContributorTest {

  private static final UUID FILE = UUID.randomUUID();
  private static final LocalDateTime T0 = LocalDateTime.of(2026, 1, 1, 9, 0);

  private static ConversationFacts conv(String src, String dst, int port, double atSeconds, long bytes) {
    LocalDateTime start = T0.plusNanos(Math.round(atSeconds * 1e9));
    return new ConversationFacts(UUID.randomUUID(), FILE,
        new FlowIdentity(src, 50000, dst, port, src, 50000, "TCP", 6, bytes, start, start.plusSeconds(1)),
        new TlsFacts(null, null, null, null, null, null, null, null, null),
        new Findings(null, null, null, List.of(), List.of(), List.of(), List.of()));
  }

  /** Every {@code every} seconds, jittered by up to {@code jitter}, about {@code bytes} each. */
  private static List<ConversationFacts> beacon(String src, String dst, int port, int n, double every, double jitter,
      long bytes, long seed) {
    Random r = new Random(seed);
    List<ConversationFacts> out = new ArrayList<>();
    for (int i = 0; i < n; i++) {
      out.add(conv(src, dst, port, i * every + (r.nextDouble() * 2 - 1) * jitter, bytes + r.nextInt(11) - 5));
    }
    return out;
  }

  private static List<Finding> findings(List<ConversationFacts> convs) {
    ConversationLookup lookup = mock(ConversationLookup.class);
    when(lookup.conversationFacts(FILE)).thenReturn(convs);
    CaseKnowledgeBuilder board = new CaseKnowledgeBuilder(FILE);
    new BeaconingContributor().contribute(KnowledgeContext.of(FILE, lookup, null, LocalityRules.RFC_ONLY), board);
    return board.build().findingsOfCategory(BeaconingContributor.BEACONING);
  }

  @Test
  void aSteadyCheckInToAServerOutsideIsABeacon() {
    var found = findings(beacon("10.0.0.5", "93.184.216.34", 443, 30, 60, 1, 300, 1));
    assertThat(found).singleElement().satisfies(f -> {
      assertThat(f.severity()).isIn(Severity.MEDIUM, Severity.HIGH);
      assertThat(f.attributes()).containsEntry("host", "10.0.0.5").containsEntry("external", "93.184.216.34")
          .containsEntry("port", 443).containsEntry("connections", 30);
      assertThat(((Number) f.attributes().get("intervalSeconds")).doubleValue()).isBetween(58.0, 62.0);
      assertThat(f.summary()).contains("93.184.216.34:443").contains("30 times").contains("every ~60 s");
      assertThat(f.evidence()).hasSize(30);
    });
  }

  @Test
  void browsingIsNot() {
    Random r = new Random(7);
    List<ConversationFacts> browsing = new ArrayList<>();
    double t = 0;
    for (int i = 0; i < 40; i++) {
      t += -Math.log(1 - r.nextDouble()) * 45; // people click at random
      browsing.add(conv("10.0.0.5", "93.184.216.34", 443, t, 2_000 + r.nextInt(400_000)));
    }
    assertThat(findings(browsing)).isEmpty();
  }

  @Test
  void dnsInsideTooFewOrTooFastAreNot() {
    assertThat(findings(beacon("10.0.0.5", "8.8.8.8", 53, 30, 60, 0, 80, 2))).as("DNS is periodic by design").isEmpty();
    assertThat(findings(beacon("10.0.0.5", "10.0.0.9", 443, 30, 60, 0, 300, 3))).as("inside the network").isEmpty();
    assertThat(findings(beacon("10.0.0.5", "93.184.216.34", 443, 6, 60, 0, 300, 4))).as("too few").isEmpty();
    assertThat(findings(beacon("10.0.0.5", "93.184.216.34", 443, 40, 0.2, 0, 300, 5))).as("a burst").isEmpty();
  }

  @Test
  void theAnswerAsksForConfirmation_andTagsWebC2() {
    var answers = BeaconingQuestionAccess.answers(beacon("10.0.0.5", "93.184.216.34", 443, 30, 60, 1, 300, 1), FILE);
    assertThat(answers).singleElement().satisfies(a -> {
      assertThat(a.headline()).contains("confirm what software on 10.0.0.5");
      assertThat(com.tracepcap.knowledge.service.CheckTechniques.of(a, x -> List.of()))
          .anySatisfy(t -> assertThat(t.toString()).contains("T1071.001"));
    });
  }
}
