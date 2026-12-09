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
   */
  public record Option(String id, String name, String kind, String tacticId, long alerts) {}

  private final IdsAlertLookup alerts;
  private final IdsRuleMetadata rules;
  private final com.tracepcap.analysis.spi.ConversationLookup conversations;

  /** A conversation's alert label: {@code "<signature> (sid:<id> sev:<n>)"} (SuricataService). */
  private static final java.util.regex.Pattern LABEL_SID = java.util.regex.Pattern.compile("\\(sid:(\\d+)");

  /**
   * The conversations' alert labels in this capture whose rule is tagged with any of {@code ids},
   * for the conversations filter; empty when no alert carries one.
   */
  public List<String> alertLabels(UUID fileId, Collection<String> ids) {
    Set<Long> sids = sids(fileId, ids);
    if (sids.isEmpty()) return List.of();
    return labelsFor(sids, conversations.distinctValues(
        fileId, com.tracepcap.analysis.spi.ConversationLookup.Facet.SURICATA_ALERT));
  }

  /** The rules in this capture tagged with any of {@code ids}, by sid: two rules can share a message. */
  Set<Long> sids(UUID fileId, Collection<String> ids) {
    Set<Long> out = new LinkedHashSet<>();
    for (IdsAlertLookup.SignatureCount c : alerts.countsBySignature(fileId)) {
      if (tagsOf(c).stream().anyMatch(t -> matches(t, ids))) out.add(c.sid());
    }
    return out;
  }

  /** The labels that name one of these sids. */
  static List<String> labelsFor(Set<Long> sids, Collection<String> labels) {
    List<String> out = new ArrayList<>();
    for (String label : labels) {
      if (label == null) continue;
      java.util.regex.Matcher m = LABEL_SID.matcher(label);
      if (m.find() && sids.contains(Long.parseLong(m.group(1)))) out.add(label);
    }
    return out;
  }

  /** Every tactic and technique this capture's alerts carry, in matrix order, techniques under each. */
  public List<Option> options(UUID fileId) {
    Map<String, Long> tactics = new LinkedHashMap<>();
    Map<String, Long> techniques = new LinkedHashMap<>();
    Map<String, AttackTag> techniqueTag = new LinkedHashMap<>();
    for (IdsAlertLookup.SignatureCount c : alerts.countsBySignature(fileId)) {
      Set<String> seen = new LinkedHashSet<>();
      for (AttackTag t : tagsOf(c)) {
        if (seen.add(t.tacticId())) tactics.merge(t.tacticId(), c.count(), Long::sum);
        if (t.techniqueId() != null && seen.add(t.techniqueId())) {
          techniques.merge(t.techniqueId(), c.count(), Long::sum);
          techniqueTag.putIfAbsent(t.techniqueId(), t);
        }
      }
    }
    List<Option> out = new ArrayList<>();
    for (String tactic : AttackMatrix.tacticIds()) {
      if (!tactics.containsKey(tactic)) continue;
      out.add(new Option(tactic, AttackMatrix.tacticName(tactic), "TACTIC", tactic, tactics.get(tactic)));
      techniqueTag.forEach((id, tag) -> {
        if (tag.tacticId().equals(tactic)) {
          out.add(new Option(id, tag.techniqueName(), "TECHNIQUE", tactic, techniques.get(id)));
        }
      });
    }
    return out;
  }

  private List<AttackTag> tagsOf(IdsAlertLookup.SignatureCount c) {
    return rules.rule(c.sid())
        .map(info -> info.attackFor(c.category()))
        .orElseGet(() -> AttackMatrix.forAlert(List.of(), null, c.category()));
  }

  /** Whether a tag carries one of the ids: its tactic, its technique, or a parent of its technique. */
  static boolean matches(AttackTag t, Collection<String> ids) {
    for (String raw : ids) {
      String id = raw.trim();
      if (id.equals(t.tacticId())) return true;
      String tech = t.techniqueId();
      if (tech != null && (tech.equals(id) || tech.startsWith(id + "."))) return true;
    }
    return false;
  }
}
