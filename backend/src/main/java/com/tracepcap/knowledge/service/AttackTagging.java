package com.tracepcap.knowledge.service;

import com.tracepcap.analysis.spi.IdsAlertLookup;
import com.tracepcap.analysis.spi.IdsRuleMetadata;
import com.tracepcap.common.attack.AttackTag;
import com.tracepcap.common.text.Humanize;
import com.tracepcap.knowledge.spi.Answer;
import com.tracepcap.knowledge.spi.InvestigationReport;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

/**
 * Every ATT&amp;CK tag on one capture, by tactic (#1477): from TracePcap's answered checks
 * ({@link CheckTechniques}) and from the IDS alerts, each alert tagged by its rule's own metadata or,
 * when the rule carries none, by its class's tactic. Grouped so each technique shows once per source,
 * with how much evidence stands behind it. Reads alerts counted per rule, never every record.
 */
@Service
@RequiredArgsConstructor
public class AttackTagging {

  /**
   * One technique (or tactic-only tag) on the capture, and what it rests on.
   *
   * @param count the answers or alerts behind it
   * @param evidence what they were, in a line
   * @param alertsBySignature for alert tags, every rule that fired and how often, most first
   */
  public record TechniqueEvidence(
      AttackTag tag, int count, String evidence, Map<String, Integer> alertsBySignature) {
    public TechniqueEvidence {
      alertsBySignature = alertsBySignature == null ? Map.of()
          : java.util.Collections.unmodifiableMap(new LinkedHashMap<>(alertsBySignature));
    }

    /** The rules that fired, most first, at most {@value AttackTagging#MAX_SIGNATURES}, for showing. */
    public List<String> signatures() {
      return alertsBySignature.keySet().stream().limit(MAX_SIGNATURES).toList();
    }
  }

  static final int MAX_SIGNATURES = 10;

  private final IdsAlertLookup alerts;
  private final IdsRuleMetadata rules;
  private final com.tracepcap.common.attack.AttackCalls calls;
  private final com.tracepcap.analysis.spi.DetectionRuleCatalog detectionRules;
  private final com.tracepcap.analysis.spi.ConversationLookup conversations;

  /** The capture's tags, tactic id → its techniques, strongest source first. */
  public Map<String, List<TechniqueEvidence>> byTactic(UUID fileId, InvestigationReport report) {
    return byTactic(fileId, answers(report));
  }

  /** The same, from answers already in hand (the story's ground truth, #1479). */
  public Map<String, List<TechniqueEvidence>> byTactic(UUID fileId, List<Answer> answers) {
    Set<String> c2s = new LinkedHashSet<>();
    answers.forEach(a -> c2s.addAll(CheckTechniques.c2Addresses(a)));
    Map<String, List<TechniqueEvidence>> grouped =
        group(answers, alerts.countsBySignature(fileId), alerts.endpointsInvolving(fileId, c2s), rules);
    // Your own detection rules' matches (#1481), for the rules that name a tactic.
    var tagged = detectionRules.rulesInEffect(fileId, null).values().stream()
        .filter(r -> r.attackTacticId() != null).toList();
    if (!tagged.isEmpty()) {
      Map<String, Long> matched = conversations.facetCounts(fileId).customSignatures();
      fromDetectionRules(tagged, matched).forEach(e -> {
        List<TechniqueEvidence> list = grouped.computeIfAbsent(e.tag().tacticId(), k -> new ArrayList<>());
        list.add(e);
        list.sort(ORDER);
      });
    }
    // An analyst's calls win (#1481): their dismissals come out, their additions go in.
    return applyCalls(grouped, calls.forFile(fileId));
  }

  /** The tags an analyst dismissed on this capture (#1481), for showing and undoing. */
  public List<com.tracepcap.common.attack.AttackCalls.Call> dismissed(UUID fileId) {
    return calls.forFile(fileId).stream().filter(c -> !c.added()).toList();
  }

  /**
   * The tags with the analyst's calls applied: dismissed machine tags taken out, additions put in
   * first as the analyst's own. A dismissal never takes out an addition: that's removed by clearing it.
   */
  static Map<String, List<TechniqueEvidence>> applyCalls(
      Map<String, List<TechniqueEvidence>> byTactic, List<com.tracepcap.common.attack.AttackCalls.Call> calls) {
    if (calls.isEmpty()) return byTactic;
    Map<String, List<TechniqueEvidence>> out = new LinkedHashMap<>();
    byTactic.forEach((tactic, list) -> {
      List<TechniqueEvidence> kept = list.stream()
          .filter(e -> !com.tracepcap.common.attack.AttackCalls.dismisses(calls, e.tag())).toList();
      if (!kept.isEmpty()) out.put(tactic, new ArrayList<>(kept));
    });
    for (var c : calls) {
      if (!c.added()) continue;
      out.computeIfAbsent(c.tacticId(), k -> new ArrayList<>()).add(0, new TechniqueEvidence(
          com.tracepcap.common.attack.AttackCalls.tagOf(c), 1, c.reason() == null ? "added by hand" : c.reason(), Map.of()));
    }
    return out;
  }

  /**
   * The tags your detection rules give (#1481): one per rule that names a tactic and matched a
   * conversation here, with how many it matched. A rule's tag names the rule, not a rule class.
   */
  static List<TechniqueEvidence> fromDetectionRules(
      Collection<com.tracepcap.analysis.spi.DetectionRuleCatalog.RuleSummary> rules, Map<String, Long> matched) {
    List<TechniqueEvidence> out = new ArrayList<>();
    for (var r : rules) {
      Long n = matched == null ? null : matched.get(r.name());
      if (n == null || n == 0 || !com.tracepcap.common.attack.AttackMatrix.isEnterpriseTactic(r.attackTacticId())) {
        continue;
      }
      String technique = AttackTag.isTechniqueId(r.attackTechniqueId()) ? r.attackTechniqueId() : null;
      AttackTag tag = new AttackTag(r.attackTacticId(), null, technique, null, AttackTag.Source.DETECTION_RULE, r.name());
      int count = (int) Math.min(Integer.MAX_VALUE, n);
      out.add(new TechniqueEvidence(tag, count,
          Humanize.plural(count, "conversation") + " matched the detection rule " + r.name(), Map.of()));
    }
    return out;
  }

  /** Board-free seam: the grouping over plain inputs, unit-testable without a capture. */
  static Map<String, List<TechniqueEvidence>> group(
      List<Answer> answers, List<IdsAlertLookup.SignatureCount> counts,
      List<IdsAlertLookup.AlertEndpoints> endpoints, IdsRuleMetadata rules) {
    Map<String, Set<Integer>> ports = serverPorts(endpoints);
    Map<AttackTag, Acc> acc = new LinkedHashMap<>();
    for (Answer a : answers) {
      for (AttackTag t : CheckTechniques.of(a, ip -> ports.getOrDefault(ip, Set.of()))) {
        acc.computeIfAbsent(t, k -> new Acc()).addAnswer(a.headline());
      }
    }
    for (IdsAlertLookup.SignatureCount c : counts) {
      List<AttackTag> tags = rules.attackFor(c.sid(), c.category());
      for (AttackTag t : tags) acc.computeIfAbsent(t, k -> new Acc()).addAlerts(c.signature(), c.count());
    }
    Map<String, List<TechniqueEvidence>> out = new LinkedHashMap<>();
    acc.forEach((tag, a) -> out.computeIfAbsent(tag.tacticId(), k -> new ArrayList<>()).add(a.evidence(tag)));
    out.values().forEach(l -> l.sort(ORDER));
    return out;
  }

  /** Checks before rules before rule classes; then the most evidence first. */
  private static final Comparator<TechniqueEvidence> ORDER =
      Comparator.<TechniqueEvidence>comparingInt(e -> rank(e.tag().source()))
          .thenComparing(Comparator.comparingInt(TechniqueEvidence::count).reversed())
          .thenComparing(e -> e.tag().techniqueId() == null ? "~" : e.tag().techniqueId());

  private static int rank(AttackTag.Source s) {
    return switch (s) {
      case ANALYST -> 0;
      case CHECK -> 1;
      case DETECTION_RULE -> 2;
      case RULE -> 3;
      case RULE_CLASS -> 4;
    };
  }

  /** Every answered check: the goals answered and every other answer. */
  static List<Answer> answers(InvestigationReport report) {
    List<Answer> out = new ArrayList<>();
    report.outcomes().stream().filter(InvestigationReport.GoalOutcome::answered)
        .forEach(o -> out.add(new Answer(o.goal().questionKey(), o.headline(), o.grade(),
            o.subjects(), o.basis(), o.attributes())));
    out.addAll(report.additional());
    return out;
  }

  /**
   * The port each address served on in the alerted flows. The server's side of a flow is the one with
   * the lower port, since a client's is ephemeral; a flow with equal ports says nothing. So a C2 that
   * also scanned someone isn't credited with its scan's source port.
   */
  static Map<String, Set<Integer>> serverPorts(List<IdsAlertLookup.AlertEndpoints> endpoints) {
    Map<String, Set<Integer>> out = new HashMap<>();
    for (IdsAlertLookup.AlertEndpoints e : endpoints) {
      if (e.srcPort() == null || e.dstPort() == null || e.srcPort().equals(e.dstPort())) continue;
      boolean srcServes = e.srcPort() < e.dstPort();
      String ip = srcServes ? e.srcIp() : e.dstIp();
      if (ip != null) out.computeIfAbsent(ip, k -> new LinkedHashSet<>()).add(srcServes ? e.srcPort() : e.dstPort());
    }
    return out;
  }

  private static final class Acc {
    int count;
    final List<String> headlines = new ArrayList<>();
    final Map<String, Integer> bySignature = new LinkedHashMap<>();

    void addAnswer(String headline) {
      count++;
      if (headline != null && !headline.isBlank() && !headlines.contains(headline)) headlines.add(headline);
    }

    void addAlerts(String signature, long n) {
      int k = (int) Math.min(Integer.MAX_VALUE, n);
      count += k;
      if (signature != null) bySignature.merge(signature, k, Integer::sum);
    }

    TechniqueEvidence evidence(AttackTag tag) {
      if (tag.source() == AttackTag.Source.CHECK) {
        String line = headlines.isEmpty() ? tag.basis() : headlines.get(0)
            + (headlines.size() > 1 ? " (and " + (headlines.size() - 1) + " more)" : "");
        return new TechniqueEvidence(tag, count, line, Map.of());
      }
      Map<String, Integer> sorted = new LinkedHashMap<>();
      bySignature.entrySet().stream()
          .sorted(Map.Entry.<String, Integer>comparingByValue().reversed())
          .forEach(e -> sorted.put(e.getKey(), e.getValue()));
      String top = sorted.isEmpty() ? "" : sorted.keySet().iterator().next();
      String line = Humanize.plural(count, "alert") + ": " + top
          + (sorted.size() > 1 ? " and " + Humanize.plural(sorted.size() - 1, "more rule") : "");
      return new TechniqueEvidence(tag, count, line, sorted);
    }
  }
}
