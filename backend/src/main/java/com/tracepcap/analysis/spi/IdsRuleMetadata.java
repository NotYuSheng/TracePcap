package com.tracepcap.analysis.spi;

import java.util.Optional;

/**
 * What the active IDS ruleset says about one rule, by its id (sid). ET Open tags most malware rules
 * with {@code metadata: ... malware_family <Name>}; that tag, not a guess from the rule's message, is
 * what names a malware family.
 */
public interface IdsRuleMetadata {

  /**
   * @param hasMetadata the rule carries a {@code metadata:} keyword at all (every ET rule does)
   * @param malwareFamily the {@code malware_family} tag, underscores as spaces ("Lumma Stealer"); null
   *     when the rule names none
   * @param attack the rule's own ATT&amp;CK tags, from its {@code mitre_*} metadata (#1477); empty
   *     when it carries none, as about half of ET's rules don't
   * @param classtype the rule's {@code classtype}, e.g. {@code trojan-activity}; null when it has none
   */
  record RuleInfo(
      boolean hasMetadata,
      String malwareFamily,
      java.util.List<com.tracepcap.common.attack.AttackTag> attack,
      String classtype) {

    public RuleInfo {
      attack = attack == null ? java.util.List.of() : java.util.List.copyOf(attack);
    }

    /** Without ATT&amp;CK tags or a class. */
    public RuleInfo(boolean hasMetadata, String malwareFamily) {
      this(hasMetadata, malwareFamily, java.util.List.of(), null);
    }

    /** The alert's ATT&amp;CK tags: the rule's own, else its class's tactic. */
    public java.util.List<com.tracepcap.common.attack.AttackTag> attackFor(String loggedCategory) {
      return com.tracepcap.common.attack.AttackMatrix.forAlert(attack, classtype, loggedCategory);
    }
  }

  /** The rule, or empty when it isn't in the active ruleset (a custom or since-removed rule). */
  Optional<RuleInfo> rule(long sid);

  /**
   * An alert's ATT&CK tags (#1477): its rule's own, else the tactic its class implies; a rule
   * outside the ruleset goes by the class the alert logged. The one place an alert gets its tags,
   * so the ATT&CK tab, the filter, the flow and an alert's chips agree.
   */
  default java.util.List<com.tracepcap.common.attack.AttackTag> attackFor(long sid, String loggedCategory) {
    return rule(sid)
        .map(r -> r.attackFor(loggedCategory))
        .orElseGet(() -> com.tracepcap.common.attack.AttackMatrix.forAlert(java.util.List.of(), null, loggedCategory));
  }

  /** No ruleset known: every lookup is empty, so callers fall back to their own reading. */
  IdsRuleMetadata NONE = sid -> Optional.empty();
}
