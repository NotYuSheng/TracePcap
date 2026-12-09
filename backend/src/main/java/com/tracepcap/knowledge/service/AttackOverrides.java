package com.tracepcap.knowledge.service;

import com.tracepcap.common.adjudication.HumanOverrideEntity;
import com.tracepcap.common.adjudication.HumanOverrideService;
import com.tracepcap.common.attack.AttackMatrix;
import com.tracepcap.common.attack.AttackTag;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

/**
 * An analyst's ATT&amp;CK calls on a capture (#1481): a technique added by hand, or a tag dismissed.
 * Stored as ordinary human overrides (question {@value #QUESTION}), so the generic adjudication
 * endpoints set and clear them and stamp the actor; the reason is the override's rationale.
 *
 * <p>Entity key {@code TA0011:T1071}, or {@code TA0011:-} for the tactic alone. Label {@code
 * ADDED:<technique name>} or {@code DISMISSED}.
 */
@Service
@RequiredArgsConstructor
public class AttackOverrides {

  public static final String QUESTION = "attack-technique";
  public static final String ADDED = "ADDED";
  public static final String DISMISSED = "DISMISSED";
  private static final String NO_TECHNIQUE = "-";

  /**
   * One analyst call.
   *
   * @param techniqueId null for a tactic-only call
   * @param techniqueName the name the analyst gave an added technique; null for a dismissal
   */
  public record Call(
      String tacticId, String techniqueId, String techniqueName, boolean added, String reason, String actor) {}

  private final HumanOverrideService overrides;

  /** The analyst's calls on this capture; empty when none, or when they can't be read. */
  public List<Call> forFile(UUID fileId) {
    List<Call> out = new ArrayList<>();
    for (HumanOverrideEntity o : overrides.findAll(QUESTION, fileId)) {
      Call c = parse(o.getEntityKey(), o.getLabel(), o.getRationale(), o.getActor());
      if (c != null) out.add(c);
    }
    return out;
  }

  /** The entity key for a tactic and (optional) technique. */
  public static String key(String tacticId, String techniqueId) {
    return tacticId + ":" + (techniqueId == null ? NO_TECHNIQUE : techniqueId);
  }

  /** One stored override as a call; null when it isn't one this reads (a malformed key or label). */
  static Call parse(String key, String label, String reason, String actor) {
    if (key == null || label == null) return null;
    String[] k = key.split(":", 2);
    if (k.length != 2 || !AttackMatrix.isEnterpriseTactic(k[0])) return null;
    String technique = NO_TECHNIQUE.equals(k[1]) ? null : k[1];
    if (technique != null && !AttackTag.isTechniqueId(technique)) return null;
    if (label.equals(DISMISSED)) return new Call(k[0], technique, null, false, reason, actor);
    if (label.startsWith(ADDED)) {
      String name = label.length() > ADDED.length() + 1 ? label.substring(ADDED.length() + 1).trim() : null;
      return new Call(k[0], technique, name == null || name.isEmpty() ? null : name, true, reason, actor);
    }
    return null;
  }

  /**
   * The tags with the analyst's calls applied: dismissed tags taken out (every source of that tactic
   * and technique), added ones put in as the analyst's own.
   */
  static Map<String, List<AttackTagging.TechniqueEvidence>> apply(
      Map<String, List<AttackTagging.TechniqueEvidence>> byTactic, List<Call> calls) {
    if (calls.isEmpty()) return byTactic;
    Map<String, List<AttackTagging.TechniqueEvidence>> out = new LinkedHashMap<>();
    byTactic.forEach((tactic, list) -> out.put(tactic, new ArrayList<>(list)));
    for (Call c : calls) {
      if (c.added()) continue;
      List<AttackTagging.TechniqueEvidence> list = out.get(c.tacticId());
      if (list == null) continue;
      list.removeIf(e -> java.util.Objects.equals(e.tag().techniqueId(), c.techniqueId()));
      if (list.isEmpty()) out.remove(c.tacticId());
    }
    for (Call c : calls) {
      if (!c.added()) continue;
      AttackTag tag = new AttackTag(c.tacticId(), null, c.techniqueId(), c.techniqueName(), AttackTag.Source.ANALYST,
          c.actor() == null ? "an analyst" : c.actor());
      out.computeIfAbsent(c.tacticId(), k -> new ArrayList<>())
          .add(0, new AttackTagging.TechniqueEvidence(tag, 1, c.reason() == null ? "added by hand" : c.reason(), Map.of()));
    }
    return out;
  }
}
