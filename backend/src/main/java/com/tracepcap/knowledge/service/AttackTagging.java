package com.tracepcap.knowledge.service;

import com.tracepcap.analysis.spi.IdsAlertLookup;
import com.tracepcap.analysis.spi.IdsRuleMetadata;
import com.tracepcap.common.attack.AttackMatrix;
import com.tracepcap.common.attack.AttackTag;
import com.tracepcap.common.text.Humanize;
import com.tracepcap.knowledge.spi.Answer;
import com.tracepcap.knowledge.spi.InvestigationReport;
import java.util.ArrayList;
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
 * with how much evidence stands behind it.
 */
@Service
@RequiredArgsConstructor
public class AttackTagging {

  /**
   * One technique (or tactic-only tag) on the capture, and what it rests on.
   *
   * @param count the answers or alerts behind it
   * @param evidence what they were, in a line
   * @param alertsBySignature for alert tags, the rules that fired and how often, most first (at most
   *     ten), for linking to their conversations and for totals that don't count an alert twice
   */
  public record TechniqueEvidence(
      AttackTag tag, int count, String evidence, Map<String, Integer> alertsBySignature) {
    public TechniqueEvidence {
      alertsBySignature = alertsBySignature == null ? Map.of()
          : java.util.Collections.unmodifiableMap(new LinkedHashMap<>(alertsBySignature));
    }

    public List<String> signatures() {
      return List.copyOf(alertsBySignature.keySet());
    }
  }

  private static final int MAX_SIGNATURES = 10;

  private final IdsAlertLookup alerts;
  private final IdsRuleMetadata rules;

  /** The capture's tags, tactic id → its techniques, strongest source first. */
  public Map<String, List<TechniqueEvidence>> byTactic(UUID fileId, InvestigationReport report) {
    List<IdsAlertLookup.IdsAlertFacts> records = alerts.forFile(fileId);
    return group(answers(report), records, rules);
  }

  /** Board-free seam: the grouping over plain inputs, unit-testable without a capture. */
  static Map<String, List<TechniqueEvidence>> group(
      List<Answer> answers, List<IdsAlertLookup.IdsAlertFacts> records, IdsRuleMetadata rules) {
    Map<String, Set<Integer>> ports = portsByAddress(records);
    Map<AttackTag, Acc> acc = new LinkedHashMap<>();
    for (Answer a : answers) {
      for (AttackTag t : CheckTechniques.of(a, ip -> ports.getOrDefault(ip, Set.of()))) {
        acc.computeIfAbsent(t, k -> new Acc()).add(a.headline(), null);
      }
    }
    for (IdsAlertLookup.IdsAlertFacts r : records) {
      List<AttackTag> tags = rules.rule(r.sid())
          .map(info -> info.attackFor(r.category()))
          .orElseGet(() -> AttackMatrix.forAlert(List.of(), null, r.category()));
      for (AttackTag t : tags) acc.computeIfAbsent(t, k -> new Acc()).add(null, r.signature());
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
      case CHECK -> 0;
      case RULE -> 1;
      case RULE_CLASS -> 2;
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

  /** The ports each address used in the alerts: its own side of each alerted flow. */
  static Map<String, Set<Integer>> portsByAddress(List<IdsAlertLookup.IdsAlertFacts> records) {
    Map<String, Set<Integer>> out = new HashMap<>();
    for (IdsAlertLookup.IdsAlertFacts r : records) {
      if (r.srcIp() != null && r.srcPort() != null) out.computeIfAbsent(r.srcIp(), k -> new LinkedHashSet<>()).add(r.srcPort());
      if (r.dstIp() != null && r.dstPort() != null) out.computeIfAbsent(r.dstIp(), k -> new LinkedHashSet<>()).add(r.dstPort());
    }
    return out;
  }

  private static final class Acc {
    int count;
    final List<String> headlines = new ArrayList<>();
    final Map<String, Integer> bySignature = new LinkedHashMap<>();

    void add(String headline, String signature) {
      count++;
      if (headline != null && !headline.isBlank() && !headlines.contains(headline)) headlines.add(headline);
      if (signature != null) bySignature.merge(signature, 1, Integer::sum);
    }

    TechniqueEvidence evidence(AttackTag tag) {
      if (tag.source() == AttackTag.Source.CHECK) {
        String line = headlines.isEmpty() ? tag.basis() : headlines.get(0)
            + (headlines.size() > 1 ? " (and " + (headlines.size() - 1) + " more)" : "");
        return new TechniqueEvidence(tag, count, line, Map.of());
      }
      List<String> sigs = bySignature.entrySet().stream()
          .sorted(Map.Entry.<String, Integer>comparingByValue().reversed())
          .map(Map.Entry::getKey).toList();
      String top = sigs.isEmpty() ? "" : sigs.get(0);
      String line = Humanize.plural(count, "alert") + ": " + top
          + (sigs.size() > 1 ? " and " + Humanize.plural(sigs.size() - 1, "more rule") : "");
      Map<String, Integer> kept = new LinkedHashMap<>();
      sigs.stream().limit(MAX_SIGNATURES).forEach(s -> kept.put(s, bySignature.get(s)));
      return new TechniqueEvidence(tag, count, line, kept);
    }
  }
}
