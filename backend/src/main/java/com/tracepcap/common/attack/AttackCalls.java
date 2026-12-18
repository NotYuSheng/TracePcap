package com.tracepcap.common.attack;

import com.tracepcap.common.adjudication.HumanOverrideEntity;
import com.tracepcap.common.adjudication.HumanOverrideService;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

/**
 * An analyst's ATT&amp;CK calls on a capture (#1481): a technique added by hand, or a tag dismissed.
 * Stored as ordinary human overrides, so the generic adjudication endpoints set and clear them,
 * check the permission and stamp the actor; the reason is the override's rationale.
 *
 * <p>Additions and dismissals are separate questions, so one never overwrites the other on the same
 * key: {@value #ADDED} (label: the technique's name) and {@value #DISMISSED} (label {@code
 * DISMISSED}). Key {@code TA0011:T1071}, or {@code TA0011:-} for the tactic alone.
 *
 * <p>Read by everything that shows a tag (the tab, the flow, the filter, the story), so a call
 * lands everywhere at once.
 */
@Service
@RequiredArgsConstructor
public class AttackCalls {

  public static final String ADDED = "attack-technique-added";
  public static final String DISMISSED = "attack-technique-dismissed";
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

  /** The analyst's calls on this capture, additions then dismissals. */
  public List<Call> forFile(UUID fileId) {
    List<Call> out = new ArrayList<>();
    for (String question : List.of(ADDED, DISMISSED)) {
      for (HumanOverrideEntity o : overrides.findAll(question, fileId)) {
        Call c = parse(question, o.getEntityKey(), o.getLabel(), o.getRationale(), o.getActor());
        if (c != null) out.add(c);
      }
    }
    return out;
  }

  /** The entity key for a tactic and (optional) technique. */
  public static String key(String tacticId, String techniqueId) {
    return tacticId + ":" + (techniqueId == null ? NO_TECHNIQUE : techniqueId);
  }

  /** One stored override as a call; null when it isn't one (a malformed key, another question). */
  public static Call parse(String question, String key, String label, String reason, String actor) {
    if (key == null) return null;
    String[] k = key.split(":", 2);
    if (k.length != 2 || !AttackMatrix.isEnterpriseTactic(k[0])) return null;
    String technique = NO_TECHNIQUE.equals(k[1]) ? null : k[1];
    if (technique != null && !AttackTag.isTechniqueId(technique)) return null;
    if (DISMISSED.equals(question)) return new Call(k[0], technique, null, false, reason, actor);
    if (ADDED.equals(question)) {
      String name = label == null || label.isBlank() ? null : label.trim();
      return new Call(k[0], technique, name, true, reason, actor);
    }
    return null;
  }

  /**
   * Whether an analyst dismissed this tag: a dismissal of its tactic and technique (or of the tactic
   * alone, for a tactic-only tag). Never an analyst's own addition, which is removed, not dismissed.
   */
  public static boolean dismisses(List<Call> calls, AttackTag tag) {
    if (tag.source() == AttackTag.Source.ANALYST) return false;
    for (Call c : calls) {
      if (!c.added() && c.tacticId().equals(tag.tacticId())
          && Objects.equals(c.techniqueId(), tag.techniqueId())) {
        return true;
      }
    }
    return false;
  }

  /** The tag an addition puts in. */
  public static AttackTag tagOf(Call added) {
    return new AttackTag(added.tacticId(), null, added.techniqueId(), added.techniqueName(),
        AttackTag.Source.ANALYST, added.actor() == null ? "an analyst" : added.actor());
  }
}
