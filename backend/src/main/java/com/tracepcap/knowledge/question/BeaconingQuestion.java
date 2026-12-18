package com.tracepcap.knowledge.question;

import com.tracepcap.knowledge.contributor.BeaconingContributor;
import com.tracepcap.knowledge.spi.Answer;
import com.tracepcap.knowledge.spi.CaseKnowledge;
import com.tracepcap.knowledge.spi.Category;
import com.tracepcap.knowledge.spi.Finding;
import com.tracepcap.knowledge.spi.Grade;
import com.tracepcap.knowledge.spi.Step;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;
import org.springframework.stereotype.Component;

/**
 * "Is a host checking in with a server outside, like a beacon?" (#375). A host's connections to one
 * external server at a steady interval, with steady small sizes, are how malware polls its C2; they
 * are also how updaters and telemetry poll their vendors. So this never calls the server a C2: it
 * names the host, the server, the rhythm and how regular it is, for an analyst to confirm.
 */
@Component
public class BeaconingQuestion implements com.tracepcap.knowledge.spi.StandardQuestion {

  static final String QUESTION = "beaconing";

  @Override
  public String question() {
    return QUESTION;
  }

  @Override
  public Set<Category> categories() {
    return Set.of(Category.COMMAND_AND_CONTROL);
  }

  @Override
  public List<Answer> answer(CaseKnowledge board) {
    List<Answer> answers = new ArrayList<>();
    for (Finding f : board.findingsOfCategory(BeaconingContributor.BEACONING)) {
      var a = f.attributes();
      Object host = a.get("host"), external = a.get("external");
      if (host == null || external == null) continue;
      String regular = "a regularity of " + percentOf(a.get("score"));
      answers.add(new Answer(
          QUESTION,
          f.summary() + " (" + regular + "). Malware checks in with its server like this; so do updaters"
              + " and telemetry: confirm what software on " + host + " does it.",
          Grade.INFERRED,
          f.concerns(),
          List.of(a.get("connections") + " connections, " + regular + " (timing "
              + percentOf(a.get("timingScore")) + ", sizes " + percentOf(a.get("sizeScore")) + ")"),
          new LinkedHashMap<>(a)).withDerivation(List.of(
              new Step(f.summary() + ", measured from each connection's start and size.", null, Grade.MEASURED,
                  f.evidence()),
              Step.of("Connections that come this evenly, moving this little each time, are scored as a beacon.",
                  Derivations.RULE_BEACONING, Grade.INFERRED))));
    }
    return answers;
  }

  private static String percentOf(Object v) {
    return v instanceof Number n ? com.tracepcap.common.text.Humanize.percent(n.doubleValue()) : "?";
  }
}
