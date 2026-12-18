package com.tracepcap.knowledge.service;

import com.tracepcap.analysis.spi.ConversationLookup;
import com.tracepcap.common.attack.AttackTag;
import com.tracepcap.common.text.Humanize;
import com.tracepcap.knowledge.spi.Category;
import com.tracepcap.knowledge.spi.EvidenceSource;
import com.tracepcap.knowledge.spi.InvestigationReport;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

/**
 * Each framework category's status on one capture (docs/architecture/investigation-framework.rst,
 * "The four statuses"): answered, ruled out, open, or not observable, with why, and the traffic in
 * the capture worth a look for it.
 */
@Service
@RequiredArgsConstructor
public class CategoryCoverage {

  /** A category's status on one capture. */
  public enum Status {
    ANSWERED,
    RULED_OUT,
    OPEN,
    NOT_OBSERVABLE
  }

  /** A protocol in this capture worth a look for a category, and its conversations. */
  public record Lead(String label, String shows, String query) {}

  /**
   * One category on one capture.
   *
   * @param unchecked no question covers it yet (still {@link Status#OPEN} when the capture could show
   *     it: a gap in TracePcap isn't a gap in the capture)
   * @param reason why it is not observable, or why it is open with no check; null otherwise
   */
  public record CategoryStatus(
      Category category, Status status, boolean unchecked, String reason, List<Lead> leads,
      List<AttackTagging.TechniqueEvidence> techniques, List<com.tracepcap.common.attack.AttackCalls.Call> dismissed) {

    public CategoryStatus {
      leads = leads == null ? List.of() : List.copyOf(leads);
      techniques = techniques == null ? List.of() : List.copyOf(techniques);
      dismissed = dismissed == null ? List.of() : List.copyOf(dismissed);
    }

    /** Without the analyst's dismissals. */
    public CategoryStatus(
        Category category, Status status, boolean unchecked, String reason, List<Lead> leads,
        List<AttackTagging.TechniqueEvidence> techniques) {
      this(category, status, unchecked, reason, leads, techniques, List.of());
    }

    /** Without ATT&CK techniques. */
    public CategoryStatus(
        Category category, Status status, boolean unchecked, String reason, List<Lead> leads) {
      this(category, status, unchecked, reason, leads, List.of(), List.of());
    }
  }

  private final CategoryCatalogue catalogue;
  private final ConversationLookup conversations;
  private final AttackTagging attackTagging;

  public List<CategoryStatus> coverage(
      UUID fileId, InvestigationReport report, CaptureContextService.CaptureContext context,
      HoneypotRoleService.HoneypotReport honeypots) {
    // Only which protocols and apps are present: two DISTINCTs, not every facet's counts (#1327).
    Set<String> l7 = new HashSet<>(
        conversations.distinctValues(fileId, ConversationLookup.Facet.PROTOCOL));
    Set<String> apps = new HashSet<>(
        conversations.distinctValues(fileId, ConversationLookup.Facet.APP_NAME));
    return withTechniques(withHoneypots(withContext(compute(catalogue.entries(),
        answeredQuestions(report), ruledOutQuestions(report), l7, apps), context), honeypots, context),
        attackTagging.byTactic(fileId, report), attackTagging.dismissed(fileId));
  }

  /** {@link #withTechniques(List, Map)} with no dismissals. */
  static List<CategoryStatus> withTechniques(
      List<CategoryStatus> statuses, Map<String, List<AttackTagging.TechniqueEvidence>> byTactic) {
    return withTechniques(statuses, byTactic, List.of());
  }

  /**
   * Each tactic's ATT&CK techniques (#1477), and what they change. Every tactic with tags shows them,
   * and tagged alerts become a lead to their conversations. Its status changes only on strong
   * evidence: a rule's own tag or a TracePcap check opens a tactic the checks ruled out or that rarely
   * shows on the wire, so Discovery and Impact get something to look at from the IDS alone. A guess
   * from a rule's class never overturns a verdict, and a tactic that never shows in traffic (Resource
   * Development) keeps its status whatever a rule says.
   */
  static List<CategoryStatus> withTechniques(
      List<CategoryStatus> statuses, Map<String, List<AttackTagging.TechniqueEvidence>> byTactic,
      List<com.tracepcap.common.attack.AttackCalls.Call> dismissed) {
    if (byTactic.isEmpty() && dismissed.isEmpty()) return statuses;
    List<CategoryStatus> out = new ArrayList<>();
    for (CategoryStatus s : statuses) {
      String tactic = s.category().attackId();
      List<AttackTagging.TechniqueEvidence> tags =
          tactic == null ? List.of() : byTactic.getOrDefault(tactic, List.of());
      List<com.tracepcap.common.attack.AttackCalls.Call> gone =
          tactic == null ? List.of() : dismissed.stream().filter(c -> c.tacticId().equals(tactic)).toList();
      if (tags.isEmpty()) {
        out.add(gone.isEmpty() ? s : new CategoryStatus(s.category(), s.status(), s.unchecked(), s.reason(),
            s.leads(), s.techniques(), gone));
        continue;
      }
      List<Lead> leads = new ArrayList<>(s.leads());
      Lead alerts = alertLead(tags);
      if (alerts != null) leads.add(alerts);
      Lead ruleLead = detectionRuleLead(tags);
      if (ruleLead != null) leads.add(ruleLead);
      boolean strong = tags.stream().anyMatch(e -> e.tag().source() != AttackTag.Source.RULE_CLASS);
      boolean never = s.category().visibility() == Category.Visibility.NEVER;
      Status status = s.status();
      String why = s.reason();
      if (status == Status.OPEN) {
        why = s.unchecked() ? "no check covers this yet, but " + tagged(tags)
            : why == null ? tagged(tags) : why + "; " + tagged(tags);
      } else if (strong && !never && (status == Status.RULED_OUT || status == Status.NOT_OBSERVABLE)) {
        // Keep what the verdict said, and say what overturned it.
        String was = s.status() == Status.RULED_OUT ? "the checks ruled it out"
            : why == null ? "it rarely shows on the wire" : why;
        why = was + ", but " + tagged(tags);
        status = Status.OPEN;
      }
      out.add(new CategoryStatus(s.category(), status, s.unchecked(), why, leads, tags, gone));
    }
    return out;
  }

  /** "2 IDS alerts here are tagged with it" / "the downloads check tags it". */
  private static String tagged(List<AttackTagging.TechniqueEvidence> tags) {
    // An analyst's own addition is said as theirs: a reader must see a person reopened it.
    List<String> analysts = tags.stream().filter(e -> e.tag().source() == AttackTag.Source.ANALYST)
        .map(e -> e.tag().basis()).distinct().toList();
    if (!analysts.isEmpty()) {
      return String.join(" and ", analysts) + " added it by hand";
    }
    // Your detection rules: named, with the conversations they matched.
    List<String> rules = tags.stream().filter(e -> e.tag().source() == AttackTag.Source.DETECTION_RULE)
        .map(e -> "the detection rule " + e.tag().basis() + " matched " + Humanize.plural(e.count(), "conversation"))
        .toList();
    int alerts = alertCount(tags);
    List<String> parts = new ArrayList<>();
    String byChecks = checksTagging(tags);
    if (byChecks != null) parts.add(byChecks);
    if (alerts > 0) {
      parts.add(Humanize.plural(alerts, "IDS alert") + " here " + (alerts == 1 ? "is" : "are") + " tagged with it");
    }
    parts.addAll(rules);
    return parts.isEmpty() ? "it is tagged here" : String.join(", and ", parts);
  }

  /** The alerts behind a tactic's tags, each counted once even when its rule gives two techniques. */
  static int alertCount(List<AttackTagging.TechniqueEvidence> tags) {
    Map<String, Integer> bySig = new LinkedHashMap<>();
    tags.forEach(e -> e.alertsBySignature().forEach((sig, n) -> bySig.merge(sig, n, Math::max)));
    return bySig.values().stream().mapToInt(Integer::intValue).sum();
  }

  /** "the downloads check tags it" / "the c2 and lateral-movement checks tag it"; null with none. */
  private static String checksTagging(List<AttackTagging.TechniqueEvidence> tags) {
    List<String> checks = tags.stream().filter(e -> e.tag().source() == AttackTag.Source.CHECK)
        .map(e -> e.tag().basis()).filter(java.util.Objects::nonNull)
        .map(b -> b.split(":", 2)[0].trim()).distinct().toList();
    if (checks.isEmpty()) return null;
    String joined = checks.size() == 1 ? checks.get(0)
        : String.join(", ", checks.subList(0, checks.size() - 1)) + " and " + checks.get(checks.size() - 1);
    return "the " + joined + (checks.size() == 1 ? " check tags it" : " checks tag it");
  }

  /** The conversations your detection rules tagged with a tactic matched, as a link to them (#1481). */
  private static Lead detectionRuleLead(List<AttackTagging.TechniqueEvidence> tags) {
    // The Conversations filter splits its list on commas, so a rule name holding one can't be named.
    List<String> names = tags.stream().filter(e -> e.tag().source() == AttackTag.Source.DETECTION_RULE)
        .map(e -> e.tag().basis()).filter(n -> n != null && !n.contains(",")).distinct().toList();
    if (names.isEmpty()) return null;
    return new Lead("Your detection rules' matches",
        Humanize.plural(names.size(), "rule") + ": " + String.join(", ", names),
        "customSignatures=" + URLEncoder.encode(String.join(",", names), StandardCharsets.UTF_8).replace("+", "%20"));
  }

  /** The alerts tagged with a tactic, as a link to their conversations. */
  private static Lead alertLead(List<AttackTagging.TechniqueEvidence> tags) {
    // The Conversations filter splits its list on commas, so a signature holding one can't be named.
    List<String> sigs = tags.stream().flatMap(e -> e.signatures().stream())
        .filter(sig -> !sig.contains(",")).distinct().limit(AttackTagging.MAX_SIGNATURES * 2L).toList();
    if (sigs.isEmpty()) return null;
    return new Lead("IDS alerts tagged with it",
        Humanize.plural(alertCount(tags), "alert") + " from " + Humanize.plural(sigs.size(), "rule"),
        "suricataAlerts=" + URLEncoder.encode(String.join(",", sigs), StandardCharsets.UTF_8).replace("+", "%20"));
  }

  /**
   * The Honeypot category from the honeypot role: answered when a host reads as one, open when a
   * host matched a signature but not enough to tell, and ruled out when every server's banners and
   * certificates were read and none matched.
   */
  static List<CategoryStatus> withHoneypots(
      List<CategoryStatus> statuses, HoneypotRoleService.HoneypotReport report,
      CaptureContextService.CaptureContext context) {
    if (report == null) return statuses;
    CaptureContextService.VantagePoint v = context == null ? null : context.vantage();
    boolean sensor = v != null && CaptureContextService.Vantage.SENSOR.key().equals(v.key());
    List<CategoryStatus> out = new ArrayList<>();
    for (CategoryStatus s : statuses) {
      out.add(s.category() == Category.HONEYPOT
          ? honeypot(report, s.leads(), sensor ? v.described() : null) : s);
    }
    return out;
  }

  /**
   * @param sensor the vantage point, when the capture reads as taken on a honeypot or sensor: then
   *     no signature match leaves the category open, not ruled out, since the context says otherwise
   */
  private static CategoryStatus honeypot(
      HoneypotRoleService.HoneypotReport r, List<Lead> leads, String sensor) {
    Category c = Category.HONEYPOT;
    List<HoneypotRoleService.HostRole> found = r.honeypots();
    if (!found.isEmpty()) {
      return new CategoryStatus(c, Status.ANSWERED, false, String.join("; ", found.stream()
          .map(h -> h.described() + ("HUMAN".equals(h.basis()) ? " (set by an analyst)" : " (inferred)"))
          .toList()), leads);
    }
    var undecided = r.hosts().stream().filter(h -> h.label() == null).toList();
    if (!undecided.isEmpty()) {
      var h = undecided.get(0);
      return new CategoryStatus(c, Status.OPEN, false, h.host() + " points at "
          + (h.honeypot() == null ? "a honeypot" : h.honeypot()) + ", but " + h.reason(), leads);
    }
    if (!r.hosts().isEmpty()) {
      // Only analysts' "not a honeypot" verdicts are left.
      return new CategoryStatus(c, Status.RULED_OUT, false, String.join("; ",
          r.hosts().stream().map(h -> h.described() + " (set by an analyst)").toList()), leads);
    }
    if (sensor != null) {
      return new CategoryStatus(c, Status.OPEN, false, "the capture reads as taken " + lower(sensor)
          + ", but nothing it sent matches a honeypot signature: a high-interaction honeypot or a"
          + " bare sensor sends nothing a signature knows", leads);
    }
    String checked = " (" + r.serversChecked() + (r.serversChecked() == 1 ? " server" : " servers")
        + " checked)";
    if (r.singleSignal() > 0) {
      return new CategoryStatus(c, Status.RULED_OUT, false, "no server showed enough: "
          + r.singleSignal() + " sent" + " only a stock honeypot"
          + " banner, which real servers send too" + checked, leads);
    }
    if (r.serversChecked() > 0) {
      return new CategoryStatus(c, Status.RULED_OUT, false,
          "no server matched a honeypot signature" + checked, leads);
    }
    return new CategoryStatus(c, Status.OPEN, false,
        "no server banners or certificates in this capture to check", leads);
  }

  /**
   * The capture-context categories answered from the capture's context, and the vantage point
   * framing what it hides: traffic between internal hosts doesn't cross an internet uplink. Only
   * when the capture has none: some internal traffic is still there to look at.
   */
  static List<CategoryStatus> withContext(
      List<CategoryStatus> statuses, CaptureContextService.CaptureContext context) {
    if (context == null) return statuses;
    CaptureContextService.VantagePoint v = context.vantage();
    boolean uplink = v != null && CaptureContextService.Vantage.UPLINK.key().equals(v.key());
    List<CategoryStatus> out = new ArrayList<>();
    for (CategoryStatus s : statuses) {
      Category c = s.category();
      if (c == Category.VANTAGE_POINT && v != null) {
        out.add(v.determined()
            ? new CategoryStatus(c, Status.ANSWERED, false,
                v.described() + ("HUMAN".equals(v.basis()) ? " (set by an analyst)" : " (inferred)"),
                List.of())
            : new CategoryStatus(c, Status.OPEN, false, v.reason(), List.of()));
      } else if (c == Category.COMPLETENESS && context.completeness() != null) {
        out.add(new CategoryStatus(c, Status.ANSWERED, false, context.completeness().label(), List.of()));
      } else if (c == Category.TIME_SPAN && context.timeSpan() != null
          && context.timeSpan().label() != null) {
        out.add(new CategoryStatus(c, Status.ANSWERED, false, context.timeSpan().label(), List.of()));
      } else if (c == Category.LATERAL_MOVEMENT && uplink && s.leads().isEmpty()
          && context.internalConversations() == 0
          && (s.status() == Status.OPEN || s.status() == Status.NOT_OBSERVABLE)) {
        out.add(new CategoryStatus(c, Status.NOT_OBSERVABLE, false,
            "taken on the internet uplink, which traffic between internal hosts doesn't cross:"
                + " a capture inside the LAN would show it", List.of()));
      } else {
        out.add(s);
      }
    }
    return out;
  }

  private static String lower(String s) {
    return s.isEmpty() ? s : Character.toLowerCase(s.charAt(0)) + s.substring(1);
  }

  /** The question keys with an answer: every goal answered, and every other answer. */
  static Set<String> answeredQuestions(InvestigationReport report) {
    Set<String> out = new HashSet<>();
    report.outcomes().stream().filter(InvestigationReport.GoalOutcome::answered)
        .forEach(o -> out.add(o.goal().questionKey()));
    report.additional().forEach(a -> out.add(a.question()));
    return out;
  }

  /** The question keys whose candidates were tested and ruled out. */
  static Set<String> ruledOutQuestions(InvestigationReport report) {
    Set<String> out = new HashSet<>();
    report.considered().forEach(c -> out.add(c.question()));
    return out;
  }

  /** Board-free seam: the status rules over plain sets, unit-testable without a capture. */
  static List<CategoryStatus> compute(
      List<CategoryCatalogue.Entry> entries, Set<String> answered, Set<String> ruledOut,
      Set<String> l7Present, Set<String> appsPresent) {
    Present present = new Present(l7Present, appsPresent);
    List<CategoryStatus> out = new ArrayList<>();
    for (CategoryCatalogue.Entry e : entries) {
      Category c = e.category();
      List<Lead> leads = present.leads(CategoryLeads.of(c));
      if (e.questions().stream().anyMatch(answered::contains)) {
        out.add(new CategoryStatus(c, Status.ANSWERED, false, null, leads));
      } else if (!e.questions().isEmpty() && ruledOut.containsAll(e.questions())) {
        // Every check that covers it tested candidates and rejected them. One check ruling out its
        // candidate (a TeamViewer peer) says nothing about the others (no C2 was looked into).
        out.add(new CategoryStatus(c, Status.RULED_OUT, false, null, leads));
      } else if (c.visibility() == Category.Visibility.NEVER
          || c.visibility() == Category.Visibility.RARELY) {
        out.add(new CategoryStatus(c, Status.NOT_OBSERVABLE, e.unchecked(), c.unseenReason(), List.of()));
      } else if (!e.unchecked() && !e.readsAnyTraffic() && leads.isEmpty()
          && e.evidence().stream().noneMatch(q -> present.has(q.source()))) {
        // Not when a lead is present: NTLM speaks to Credential Access even though its only check
        // reads Kerberos, so the category stays open with NTLM to look at.
        out.add(new CategoryStatus(c, Status.NOT_OBSERVABLE, false, missing(e), List.of()));
      } else {
        out.add(new CategoryStatus(c, Status.OPEN, e.unchecked(),
            e.unchecked() ? "no check covers this yet" : null, leads));
      }
    }
    return out;
  }

  /** "no SMB or DCE-RPC in this capture", from the traffic its questions read. */
  private static String missing(CategoryCatalogue.Entry e) {
    List<String> labels = e.evidence().stream().map(q -> q.source().label()).distinct().toList();
    String joined = labels.size() == 1 ? labels.get(0)
        : String.join(", ", labels.subList(0, labels.size() - 1)) + " or " + labels.get(labels.size() - 1);
    return "no " + joined + " in this capture";
  }

  /** The protocols and apps one capture holds, matched the way the Conversations filters take them. */
  private static final class Present {
    private final Map<String, String> l7 = new LinkedHashMap<>();
    private final Map<String, String> apps = new LinkedHashMap<>();

    Present(Set<String> l7Present, Set<String> appsPresent) {
      l7Present.forEach(p -> l7.put(p.toUpperCase(Locale.ROOT), p));
      appsPresent.forEach(a -> apps.put(a.toLowerCase(Locale.ROOT), a));
    }

    boolean has(EvidenceSource s) {
      return !viaL7(s).isEmpty() || !viaApps(s).isEmpty();
    }

    List<String> viaL7(EvidenceSource s) {
      return s.l7().stream().filter(n -> l7.containsKey(n.toUpperCase(Locale.ROOT))).toList();
    }

    List<String> viaApps(EvidenceSource s) {
      return s.apps().stream().map(n -> apps.get(n.toLowerCase(Locale.ROOT)))
          .filter(java.util.Objects::nonNull).toList();
    }

    /**
     * The leads present, each linked to its conversations. The filters combine with AND, so a link
     * uses one: nDPI's name is usually the better net, tshark's when the source says so (TLS, HTTP).
     */
    List<Lead> leads(List<EvidenceSource> sources) {
      List<Lead> out = new ArrayList<>();
      for (EvidenceSource s : sources) {
        List<String> byL7 = viaL7(s);
        List<String> byApp = viaApps(s);
        if (byL7.isEmpty() && byApp.isEmpty()) continue;
        boolean useL7 = !byL7.isEmpty() && (s.byL7() || byApp.isEmpty());
        String query = useL7
            ? "l7Protocols=" + encode(String.join(",", byL7))
            : "apps=" + encode(String.join(",", byApp));
        out.add(new Lead(s.label(), s.shows(), query));
      }
      return out;
    }

    private static String encode(String s) {
      return URLEncoder.encode(s, StandardCharsets.UTF_8).replace("+", "%20");
    }
  }
}
