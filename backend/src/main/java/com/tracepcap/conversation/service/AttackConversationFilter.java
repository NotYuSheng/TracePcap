package com.tracepcap.conversation.service;

import com.tracepcap.analysis.spi.IdsAlertLookup;
import com.tracepcap.analysis.spi.IdsRuleMetadata;
import com.tracepcap.common.attack.AttackMatrix;
import com.tracepcap.common.attack.AttackTag;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

/**
 * Conversations by MITRE ATT&amp;CK tactic or technique (#1480), through their IDS alerts: an id
 * picks the rules in this capture whose tags carry it (the rule's own, or its class's tactic), and
 * the conversations those rules fired on. A parent technique ({@code T1021}) takes its
 * sub-techniques ({@code T1021.002}) too.
 */
@Service
@RequiredArgsConstructor
public class AttackConversationFilter {

  /**
   * One tactic or technique this capture's alerts are tagged with, and how many alerts carry it.
   *
   * @param kind {@code TACTIC} or {@code TECHNIQUE}
   * @param tacticId the tactic it falls under
   * @param alerts how many IDS alerts carry it
   * @param ruleMatches how many conversations your detection rules tagged with it matched (a
   *     conversation two rules match counts twice)
   */
  public record Option(String id, String name, String kind, String tacticId, long alerts, long ruleMatches) {}

  private final IdsAlertLookup alerts;
  private final IdsRuleMetadata rules;
  private final com.tracepcap.analysis.spi.ConversationLookup conversations;
  /** The analyst's calls: a dismissed tag neither filters nor is offered (#1481). */
  private final com.tracepcap.common.attack.AttackCalls calls;
  /** Your detection rules that name a tactic (#1481): their matches count too. */
  private final com.tracepcap.analysis.spi.DetectionRuleCatalog detectionRules;

  /**
   * The conversations' alert labels in this capture that name one of these rules, for the
   * conversations filter; empty when none does.
   */
  public List<String> alertLabels(UUID fileId, Set<Long> sids) {
    if (sids.isEmpty()) return List.of();
    return labelsFor(sids, conversations.distinctValues(
        fileId, com.tracepcap.analysis.spi.ConversationLookup.Facet.SURICATA_ALERT));
  }

  /** The rules in this capture tagged with any of {@code ids}, by sid: two rules can share a message. */
  public Set<Long> sids(UUID fileId, Collection<String> ids) {
    var dismissed = callsOf(fileId);
    Set<Long> out = new LinkedHashSet<>();
    for (IdsAlertLookup.SignatureCount c : alerts.countsBySignature(fileId)) {
      if (tagsOf(c, dismissed).stream().anyMatch(t -> matches(t, ids))) out.add(c.sid());
    }
    return out;
  }

  /** The labels that name one of these sids. */
  static List<String> labelsFor(Set<Long> sids, Collection<String> labels) {
    List<String> out = new ArrayList<>();
    for (String label : labels) {
      Long sid = IdsAlertLookup.sidOf(label);
      if (sid != null && sids.contains(sid)) out.add(label);
    }
    return out;
  }

  /**
   * Every tactic and technique this capture's alerts, and your detection rules' matches, carry, in matrix order, each tactic's techniques
   * under it: a technique filed under two tactics is listed under both.
   */
  public List<Option> options(UUID fileId) {
    Map<String, Long> tactics = new LinkedHashMap<>();
    // tactic id → technique id → [alerts, name]
    Map<String, Map<String, Long>> techniques = new LinkedHashMap<>();
    Map<String, String> names = new LinkedHashMap<>();
    var dismissed = callsOf(fileId);
    for (IdsAlertLookup.SignatureCount c : alerts.countsBySignature(fileId)) {
      Set<String> seenTactics = new LinkedHashSet<>();
      Set<List<String>> seenTechniques = new LinkedHashSet<>();
      for (AttackTag t : tagsOf(c, dismissed)) {
        if (seenTactics.add(t.tacticId())) tactics.merge(t.tacticId(), c.count(), Long::sum);
        if (t.techniqueId() != null && seenTechniques.add(List.of(t.tacticId(), t.techniqueId()))) {
          techniques.computeIfAbsent(t.tacticId(), k -> new LinkedHashMap<>())
              .merge(t.techniqueId(), c.count(), Long::sum);
          names.putIfAbsent(t.techniqueId(), t.techniqueName());
        }
      }
    }
    // Rule matches are conversations, not alerts: counted apart (#1481).
    Map<String, Long> ruleTactics = new LinkedHashMap<>();
    Map<String, Map<String, Long>> ruleTechniques = new LinkedHashMap<>();
    var rules = taggedRules(fileId);
    if (!rules.isEmpty()) {
      Map<String, Long> matched = conversations.facetCounts(fileId).customSignatures();
      for (var r : rules) {
        Long n = matched.get(r.name());
        AttackTag t = ruleTag(r);
        if (n == null || n == 0 || t == null || com.tracepcap.common.attack.AttackCalls.dismisses(dismissed, t)) continue;
        ruleTactics.merge(t.tacticId(), n, Long::sum);
        if (t.techniqueId() != null) {
          ruleTechniques.computeIfAbsent(t.tacticId(), k -> new LinkedHashMap<>()).merge(t.techniqueId(), n, Long::sum);
          names.putIfAbsent(t.techniqueId(), null);
        }
      }
    }
    List<Option> out = new ArrayList<>();
    for (String tactic : AttackMatrix.tacticIds()) {
      if (!tactics.containsKey(tactic) && !ruleTactics.containsKey(tactic)) continue;
      out.add(new Option(tactic, AttackMatrix.tacticName(tactic), "TACTIC", tactic,
          tactics.getOrDefault(tactic, 0L), ruleTactics.getOrDefault(tactic, 0L)));
      Map<String, Long> byAlerts = techniques.getOrDefault(tactic, Map.of());
      Map<String, Long> byRules = ruleTechniques.getOrDefault(tactic, Map.of());
      Set<String> ids = new LinkedHashSet<>(byAlerts.keySet());
      ids.addAll(byRules.keySet());
      for (String id : ids) {
        out.add(new Option(id, names.get(id), "TECHNIQUE", tactic,
            byAlerts.getOrDefault(id, 0L), byRules.getOrDefault(id, 0L)));
      }
    }
    return out;
  }

  private List<AttackTag> tagsOf(
      IdsAlertLookup.SignatureCount c, List<com.tracepcap.common.attack.AttackCalls.Call> dismissed) {
    return rules.attackFor(c.sid(), c.category()).stream()
        .filter(t -> !com.tracepcap.common.attack.AttackCalls.dismisses(dismissed, t)).toList();
  }

  /** Your detection rules in effect here whose tag carries one of {@code ids}, by name (#1481). */
  public List<String> detectionRuleNames(UUID fileId, Collection<String> ids) {
    var dismissed = callsOf(fileId);
    List<String> out = new ArrayList<>();
    for (var r : taggedRules(fileId)) {
      AttackTag t = ruleTag(r);
      if (t != null && !com.tracepcap.common.attack.AttackCalls.dismisses(dismissed, t) && matches(t, ids)) {
        out.add(r.name());
      }
    }
    return out;
  }

  private List<com.tracepcap.analysis.spi.DetectionRuleCatalog.RuleSummary> taggedRules(UUID fileId) {
    if (detectionRules == null) return List.of();
    return detectionRules.rulesInEffect(fileId, null).values().stream()
        .filter(r -> r.attackTacticId() != null).toList();
  }

  private static AttackTag ruleTag(com.tracepcap.analysis.spi.DetectionRuleCatalog.RuleSummary r) {
    if (!AttackMatrix.isEnterpriseTactic(r.attackTacticId())) return null;
    String technique = AttackTag.isTechniqueId(r.attackTechniqueId()) ? r.attackTechniqueId() : null;
    return new AttackTag(r.attackTacticId(), null, technique, null, AttackTag.Source.DETECTION_RULE, r.name());
  }

  private List<com.tracepcap.common.attack.AttackCalls.Call> callsOf(UUID fileId) {
    return calls == null ? List.of() : calls.forFile(fileId);
  }

  /** Whether a tag carries one of the ids: its tactic, its technique, or a parent of its technique. */
  static boolean matches(AttackTag t, Collection<String> ids) {
    for (String raw : ids) {
      if (raw == null) continue;
      String id = raw.trim().toUpperCase(java.util.Locale.ROOT);
      if (id.equals(t.tacticId())) return true;
      String tech = t.techniqueId();
      if (tech != null && (tech.equals(id) || tech.startsWith(id + "."))) return true;
    }
    return false;
  }
}
