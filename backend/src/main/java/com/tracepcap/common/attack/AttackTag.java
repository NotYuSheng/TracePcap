package com.tracepcap.common.attack;

import java.util.regex.Pattern;

/**
 * One MITRE ATT&amp;CK tag on something TracePcap saw (#1477): the tactic it falls under, the
 * technique when one is known, and where the tag came from. Every tag says its source, since a tag
 * the ruleset's authors wrote, one TracePcap's own check implies and one guessed from a rule's class
 * deserve different trust.
 *
 * @param tacticId {@code TA0011}; never null
 * @param tacticName {@code Command and Control}, filled from the id when null
 * @param techniqueId {@code T1571} or {@code T1021.002}; null for a tactic-only tag
 * @param techniqueName {@code Non-Standard Port}; null when no technique
 * @param source who tagged it
 * @param basis what it was tagged from, in a few words: the check ({@code c2}), the rule's class
 *     ({@code trojan-activity}) or the rule's signature
 */
public record AttackTag(
    String tacticId,
    String tacticName,
    String techniqueId,
    String techniqueName,
    Source source,
    String basis) {

  /** Who put the tag on. */
  public enum Source {
    /** The IDS rule's own {@code mitre_*} metadata, written by the ruleset's authors. */
    RULE,
    /** TracePcap's mapping from one of its checks to what that check shows. */
    CHECK,
    /** The rule carries no tag, so its class gives the tactic, and never a technique. */
    RULE_CLASS,
    /** An analyst added it to this capture by hand, with a reason (#1481). */
    ANALYST,
    /** One of TracePcap's own detection rules, which names the tactic its matches show (#1481). */
    DETECTION_RULE
  }

  private static final Pattern TACTIC = Pattern.compile("TA\\d{4}");
  private static final Pattern TECHNIQUE = Pattern.compile("T\\d{4}(\\.\\d{3})?");

  public AttackTag {
    if (tacticId == null || !TACTIC.matcher(tacticId).matches()) {
      throw new IllegalArgumentException("Not an ATT&CK tactic id: " + tacticId);
    }
    if (techniqueId != null && !TECHNIQUE.matcher(techniqueId).matches()) {
      throw new IllegalArgumentException("Not an ATT&CK technique id: " + techniqueId);
    }
    if (source == null) throw new IllegalArgumentException("An ATT&CK tag needs its source");
    if (!AttackMatrix.isEnterpriseTactic(tacticId)) {
      // Mobile and ICS tactics share the id shape; no category shows them, so none is made.
      throw new IllegalArgumentException("Not an ATT&CK Enterprise tactic: " + tacticId);
    }
    if (tacticName == null) tacticName = AttackMatrix.tacticName(tacticId);
    if (techniqueId == null) techniqueName = null;
  }

  /** A tag with a technique. */
  public static AttackTag technique(
      String tacticId, String techniqueId, String techniqueName, Source source, String basis) {
    return new AttackTag(tacticId, null, techniqueId, techniqueName, source, basis);
  }

  /** A tag naming the tactic only. */
  public static AttackTag tactic(String tacticId, Source source, String basis) {
    return new AttackTag(tacticId, null, null, null, source, basis);
  }

  /** Whether {@code id} has the shape of a tactic id. */
  public static boolean isTacticId(String id) {
    return id != null && TACTIC.matcher(id).matches();
  }

  /** Whether {@code id} has the shape of a technique id. */
  public static boolean isTechniqueId(String id) {
    return id != null && TECHNIQUE.matcher(id).matches();
  }
}
