package com.tracepcap.knowledge.question;

import com.tracepcap.knowledge.contributor.HoneypotContributor;
import com.tracepcap.knowledge.spi.Answer;
import com.tracepcap.knowledge.spi.CaseKnowledge;
import com.tracepcap.knowledge.spi.EntityRef;
import com.tracepcap.knowledge.spi.EntityType;
import com.tracepcap.knowledge.spi.Grade;
import com.tracepcap.knowledge.spi.Relationship;
import com.tracepcap.knowledge.spi.StandardQuestion;
import com.tracepcap.knowledge.spi.Category;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.stereotype.Component;

/**
 * "Which host is the victim?" — deterministically: an internal host that talks to a known malware
 * C2 (a {@code communicates-with} edge to an external that a {@code c2-of} edge marks). Keyed on the
 * C2, not on "any host in any IDS alert", so the domain controller a policy alert happens to mention
 * is not mislabelled a victim. Enriched with the signed-in user so the answer is a real lead.
 *
 * <p>A honeypot is never a victim: it talks to the C2 because it was built to be attacked, so {@link
 * HoneypotActivityQuestion} answers it, as the attack it recorded.
 */
@Component
public class VictimQuestion implements StandardQuestion {

  static final String QUESTION = "victim";

  @Override
  public String question() {
    return QUESTION;
  }

  @Override
  public Set<Category> categories() {
    return Set.of(Category.VICTIM);
  }

  @Override
  public List<Answer> answer(CaseKnowledge board) {
    Set<EntityRef> c2s = new LinkedHashSet<>();
    for (Relationship c2of : board.relationshipsWithPredicate("c2-of")) {
      c2s.add(c2of.from());
    }
    if (c2s.isEmpty()) return List.of();

    // victim host -> the C2s it was seen contacting (deduped: several communicates-with edges — one
    // per alerted conversation plus the aggregated traffic edge — can name the same C2)
    Map<EntityRef, Set<String>> victims = new LinkedHashMap<>();
    Map<EntityRef, Set<EntityRef>> contacted = new LinkedHashMap<>();
    Set<String> decoys = HoneypotContributor.honeypots(board).keySet();
    for (Relationship comm : board.relationshipsWithPredicate("communicates-with")) {
      if (comm.from().type() == EntityType.HOST && c2s.contains(comm.to())
          && !decoys.contains(comm.from().key())) {
        victims.computeIfAbsent(comm.from(), k -> new LinkedHashSet<>())
            .add("contacted C2 " + comm.to().key());
        contacted.computeIfAbsent(comm.from(), k -> new LinkedHashSet<>()).add(comm.to());
      }
    }

    List<Answer> answers = new ArrayList<>();
    victims.forEach((host, basis) -> {
      String user = signedInUser(board, host);
      Map<String, Object> attrs = new LinkedHashMap<>();
      attrs.put("host", host.key());
      // Which machine it is (#1665 follow-up): its name, MAC and vendor, from the host's own board
      // entry. The story used to be told only the address, so it named the victim by IP and left
      // the hostname and MAC out even though the analysis had them.
      Map<String, Object> hostFacts = board.entity(host).map(e -> e.attributes()).orElse(Map.of());
      String hostname = text(hostFacts.get("hostname"));
      String mac = text(hostFacts.get("mac"));
      String vendor = text(hostFacts.get("manufacturer"));
      if (hostname != null) attrs.put("hostname", hostname);
      if (mac != null) attrs.put("mac", mac);
      if (vendor != null) attrs.put("vendor", vendor);
      if (user != null) attrs.put("signedInUser", user);
      List<String> machine = new ArrayList<>();
      if (hostname != null) machine.add(hostname);
      if (mac != null) machine.add(mac + (vendor != null ? " (" + vendor + ")" : ""));
      String headline =
          host.key()
              + (machine.isEmpty() ? "" : " (" + String.join(", ", machine) + ")")
              + " — contacted a known malware C2"
              + (user != null ? " (signed in as " + user + ")" : "");
      List<com.tracepcap.knowledge.spi.Step> steps = new ArrayList<>();
      Set<EntityRef> itsC2s = contacted.getOrDefault(host, Set.of());
      for (Relationship c2of : board.relationshipsWithPredicate("c2-of")) {
        if (!itsC2s.contains(c2of.from())) continue;
        String fam = EntityRef.UNIDENTIFIED_MALWARE.equals(c2of.to().key()) ? "unidentified malware" : c2of.to().key();
        String found = c2of.from().key() + " is a command-and-control server for " + fam
            + " (the command & control answer shows how).";
        if (steps.stream().noneMatch(s -> s.found().equals(found))) {
          steps.add(com.tracepcap.knowledge.spi.Step.of(found, null, Grade.INFERRED));
        }
      }
      for (EntityRef c2 : itsC2s) {
        steps.add(new com.tracepcap.knowledge.spi.Step(host.key() + " talked to " + c2.key() + ".",
            Derivations.RULE_VICTIM, Grade.INFERRED, Derivations.conversationsBetween(board, host, c2)));
      }
      if (hostname != null || mac != null) {
        String how = text(hostFacts.get("hostnameSource"));
        steps.add(com.tracepcap.knowledge.spi.Step.of(host.key() + " is "
            + (hostname != null ? hostname + (how != null ? " (name from " + how + ")" : "") : "a machine")
            + (mac != null ? ", MAC " + mac + (vendor != null ? " (" + vendor + ")" : "") : "")
            + ", from the host's classification.", null, Grade.MEASURED));
      }
      if (user != null) {
        Grade signIn = board.relationshipsFrom(host, "signed-in-as").get(0).grade();
        steps.add(com.tracepcap.knowledge.spi.Step.of(host.key() + " was signed in as " + user
            + " (the signed-in user answer shows how).", null, signIn));
      }
      answers.add(
          new Answer(QUESTION, headline, Grade.INFERRED, List.of(host), new ArrayList<>(basis), attrs)
              .withDerivation(steps));
    });
    return answers;
  }

  private static String text(Object v) {
    return v == null || v.toString().isBlank() ? null : v.toString();
  }

  private String signedInUser(CaseKnowledge board, EntityRef host) {
    List<Relationship> signedIn = board.relationshipsFrom(host, "signed-in-as");
    return signedIn.isEmpty() ? null : signedIn.get(0).to().key();
  }
}
