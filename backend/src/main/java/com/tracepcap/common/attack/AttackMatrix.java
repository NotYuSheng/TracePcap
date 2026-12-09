package com.tracepcap.common.attack;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * The MITRE ATT&amp;CK Enterprise tactics, and how an IDS alert gets its tags (#1477). One owner for
 * the tactic ids: {@code knowledge.spi.Category} names its activities by these constants.
 *
 * <p>Written against ATT&amp;CK Enterprise {@value #VERSION}. Tactic ids haven't changed since the
 * matrix gained Reconnaissance and Resource Development in v8; technique ids are kept to ones that
 * long-standing releases share.
 */
public final class AttackMatrix {

  private AttackMatrix() {}

  /** The ATT&amp;CK Enterprise release the ids and names here were checked against. */
  public static final String VERSION = "v17";

  public static final String RECONNAISSANCE = "TA0043";
  public static final String RESOURCE_DEVELOPMENT = "TA0042";
  public static final String INITIAL_ACCESS = "TA0001";
  public static final String EXECUTION = "TA0002";
  public static final String PERSISTENCE = "TA0003";
  public static final String PRIVILEGE_ESCALATION = "TA0004";
  public static final String DEFENSE_EVASION = "TA0005";
  public static final String CREDENTIAL_ACCESS = "TA0006";
  public static final String DISCOVERY = "TA0007";
  public static final String LATERAL_MOVEMENT = "TA0008";
  public static final String COLLECTION = "TA0009";
  public static final String COMMAND_AND_CONTROL = "TA0011";
  public static final String EXFILTRATION = "TA0010";
  public static final String IMPACT = "TA0040";

  /** The tactics in the matrix's order, id → name. */
  private static final Map<String, String> TACTICS = new LinkedHashMap<>();

  static {
    TACTICS.put(RECONNAISSANCE, "Reconnaissance");
    TACTICS.put(RESOURCE_DEVELOPMENT, "Resource Development");
    TACTICS.put(INITIAL_ACCESS, "Initial Access");
    TACTICS.put(EXECUTION, "Execution");
    TACTICS.put(PERSISTENCE, "Persistence");
    TACTICS.put(PRIVILEGE_ESCALATION, "Privilege Escalation");
    TACTICS.put(DEFENSE_EVASION, "Defense Evasion");
    TACTICS.put(CREDENTIAL_ACCESS, "Credential Access");
    TACTICS.put(DISCOVERY, "Discovery");
    TACTICS.put(LATERAL_MOVEMENT, "Lateral Movement");
    TACTICS.put(COLLECTION, "Collection");
    TACTICS.put(COMMAND_AND_CONTROL, "Command and Control");
    TACTICS.put(EXFILTRATION, "Exfiltration");
    TACTICS.put(IMPACT, "Impact");
  }

  /** The tactic's name, or null for an id that isn't one. */
  public static String tacticName(String tacticId) {
    return TACTICS.get(tacticId);
  }

  /** The tactic ids in the matrix's order. */
  public static List<String> tacticIds() {
    return List.copyOf(TACTICS.keySet());
  }

  /**
   * The tactic an IDS rule's class implies, for a rule that carries no ATT&amp;CK tag of its own.
   * Keyed by the short class name ({@code trojan-activity}) and by its description as Suricata logs
   * it ({@code A Network Trojan was detected}). Only classes that name an activity: policy, info and
   * protocol-decode classes say nothing about a tactic, so they give none.
   */
  private static final Map<String, String> CLASS_TACTIC = new LinkedHashMap<>();

  /** A logged class description → its short name, so a tag always names the class the same way. */
  private static final Map<String, String> CLASS_NAME = new LinkedHashMap<>();

  private static void klass(String shortName, String description, String tacticId) {
    CLASS_TACTIC.put(shortName, tacticId);
    CLASS_TACTIC.put(description.toLowerCase(Locale.ROOT), tacticId);
    CLASS_NAME.put(shortName, shortName);
    CLASS_NAME.put(description.toLowerCase(Locale.ROOT), shortName);
  }

  static {
    klass("trojan-activity", "A Network Trojan was detected", COMMAND_AND_CONTROL);
    klass("command-and-control", "Malware Command and Control Activity Detected", COMMAND_AND_CONTROL);
    klass("domain-c2", "Domain Observed Used for C2 Detected", COMMAND_AND_CONTROL);
    klass("exploit-kit", "Exploit Kit Activity Detected", INITIAL_ACCESS);
    klass("web-application-attack", "Web Application Attack", INITIAL_ACCESS);
    klass("attempted-admin", "Attempted Administrator Privilege Gain", INITIAL_ACCESS);
    klass("attempted-user", "Attempted User Privilege Gain", INITIAL_ACCESS);
    klass("social-engineering", "Possible Social Engineering Attempted", INITIAL_ACCESS);
    klass("successful-admin", "Successful Administrator Privilege Gain", PRIVILEGE_ESCALATION);
    klass("successful-user", "Successful User Privilege Gain", PRIVILEGE_ESCALATION);
    klass("attempted-recon", "Attempted Information Leak", RECONNAISSANCE);
    klass("network-scan", "Detection of a Network Scan", RECONNAISSANCE);
    klass("external-ip-check", "Device Retrieving External IP Address Detected", DISCOVERY);
    klass("credential-theft", "Successful Credential Theft Detected", CREDENTIAL_ACCESS);
    klass("default-login-attempt", "Attempt to login by a default username and password", CREDENTIAL_ACCESS);
    klass("attempted-dos", "Attempted Denial of Service", IMPACT);
    klass("successful-dos", "Denial of Service", IMPACT);
    klass("denial-of-service", "Detection of a Denial of Service Attack", IMPACT);
    klass("coin-mining", "Crypto Currency Mining Activity Detected", IMPACT);
  }

  /** The tactic a rule class implies, or null when it implies none. */
  public static String tacticForClass(String classtypeOrDescription) {
    if (classtypeOrDescription == null || classtypeOrDescription.isBlank()) return null;
    return CLASS_TACTIC.get(classtypeOrDescription.trim().toLowerCase(Locale.ROOT));
  }

  /**
   * An IDS alert's tags: the rule's own when it carries any, otherwise the tactic its class implies
   * (never a technique), otherwise none.
   *
   * @param ruleTags the rule's {@code mitre_*} tags (may be empty)
   * @param classtype the rule's class from the rules file (may be null)
   * @param category the class as the alert logged it, the fallback for a rule not in the ruleset
   */
  public static List<AttackTag> forAlert(List<AttackTag> ruleTags, String classtype, String category) {
    if (ruleTags != null && !ruleTags.isEmpty()) return ruleTags;
    String klass = tacticForClass(classtype) != null ? classtype : category;
    String tactic = tacticForClass(klass);
    if (tactic == null) return List.of();
    // Named by its short name whichever way it was found, so one class groups as one tag.
    String basis = CLASS_NAME.get(klass.trim().toLowerCase(Locale.ROOT));
    return List.of(AttackTag.tactic(tactic, AttackTag.Source.RULE_CLASS, basis));
  }

  /** Whether {@code id} is one of the 14 Enterprise tactics (not Mobile's or ICS's). */
  public static boolean isEnterpriseTactic(String id) {
    return id != null && TACTICS.containsKey(id);
  }

  /**
   * The tactic id for a name as ET's metadata writes it ({@code Command_And_Control}), or null.
   */
  public static String tacticIdForName(String name) {
    if (name == null) return null;
    String n = name.replace('_', ' ').trim();
    for (Map.Entry<String, String> e : TACTICS.entrySet()) {
      if (e.getValue().equalsIgnoreCase(n)) return e.getKey();
    }
    return null;
  }

  /**
   * Pairs a rule's {@code mitre_*} values into tags: the i-th tactic with the i-th technique when the
   * counts agree, every technique under the first tactic when they don't. Every Enterprise tactic the
   * rule names is kept: one no technique landed under gets a tactic-only tag. Ids of the wrong shape,
   * and tactics outside Enterprise (Mobile, ICS), are dropped: a typo shouldn't become a tag, and no
   * category could show another matrix's tactic.
   */
  public static List<AttackTag> fromRuleMetadata(
      List<String> tacticIds, List<String> techniqueIds, List<String> techniqueNames, String basis) {
    List<String> tactics = tacticIds.stream().filter(AttackMatrix::isEnterpriseTactic).distinct().toList();
    if (tactics.isEmpty()) return List.of();
    List<AttackTag> out = new ArrayList<>();
    boolean paired = tacticIds.size() == techniqueIds.size();
    for (int i = 0; i < techniqueIds.size(); i++) {
      String tech = techniqueIds.get(i);
      if (!AttackTag.isTechniqueId(tech)) continue;
      String tactic = paired && isEnterpriseTactic(tacticIds.get(i)) ? tacticIds.get(i) : tactics.get(0);
      String name = i < techniqueNames.size() ? techniqueNames.get(i).replace('_', ' ').trim() : null;
      AttackTag tag = AttackTag.technique(tactic, tech, name, AttackTag.Source.RULE, basis);
      if (!out.contains(tag)) out.add(tag);
    }
    for (String t : tactics) {
      if (out.stream().noneMatch(tag -> tag.tacticId().equals(t))) {
        out.add(AttackTag.tactic(t, AttackTag.Source.RULE, basis));
      }
    }
    return out;
  }
}
