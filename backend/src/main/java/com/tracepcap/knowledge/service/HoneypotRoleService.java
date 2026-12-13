package com.tracepcap.knowledge.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracepcap.analysis.spi.ConversationLookup;
import com.tracepcap.analysis.spi.ConversationLookup.HostOpenings;
import com.tracepcap.analysis.spi.ConversationLookup.ServerCertificate;
import com.tracepcap.analysis.spi.ServiceBannerLookup;
import com.tracepcap.analysis.spi.ServiceBannerLookup.Banner;
import com.tracepcap.common.adjudication.HumanOverrideEntity;
import com.tracepcap.common.adjudication.HumanOverrideService;
import com.tracepcap.common.adjudication.ManualEvidenceEntity;
import com.tracepcap.common.adjudication.ManualEvidenceRepository;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

/**
 * Which hosts in a capture are honeypots (docs/architecture/investigation-framework.rst,
 * "Honeypots"). Stock honeypots give themselves away: a default banner, a default certificate, a
 * Windows SMB server on a Linux stack. Each is a <em>signal</em>, matched against the bundled
 * signature file ({@value #SIGNATURES}), or read from how the host behaves.
 *
 * <p><b>One signal is never enough.</b> A real Debian 12 server sends Cowrie's default banner, and a
 * real Synology sends Dionaea's FTP greeting. A host reads as a honeypot when it shows at least two
 * signals, one of them a signature, worth {@value #CONCLUDE} points together: graded INFERRED, as
 * the research it follows does (Srinivasa et al., 2021).
 *
 * <p>The role is a vote an analyst can overrule, per host: it answers the {@value #QUESTION}
 * question about the host's address through the generic adjudication override and evidence
 * endpoints. Evidence adds its weight; an override wins outright.
 */
@Service
@RequiredArgsConstructor
public class HoneypotRoleService {

  public static final String QUESTION = "honeypot";

  public static final String HONEYPOT = "Honeypot";

  public static final String NOT_HONEYPOT = "Not a honeypot";

  static final String SIGNATURES = "honeypot/signatures.json";

  /** Points a host's signals need between them to read as a honeypot. */
  static final int CONCLUDE = 60;

  /** At least this many hosts opened conversations to it: the fan-in a decoy draws. */
  static final int FAN_IN_OPENERS = 5;

  /** It opened at most this share of its own conversations: a decoy starts nothing. */
  static final double FAN_OUT_SHARE = 0.1;

  /** It answered at least this many ports: a real server exposes a few. */
  static final int MANY_PORTS = 5;

  /** Top two candidates within this many points of each other: contested. */
  static final int CONTESTED_MARGIN = 15;

  /**
   * Behaviour is read for at most this many hosts, the strongest signatures first: a capture that
   * scans the internet can meet hundreds of servers still sending an old honeypot's banner.
   */
  static final int MAX_EXAMINED = 50;

  /** How much a signal counts for. */
  public enum Strength {
    STRONG(45),
    MEDIUM(30),
    WEAK(15);

    final int points;

    Strength(int points) {
      this.points = points;
    }
  }

  /** One fingerprint from the signature file. */
  record Signature(String id, String honeypot, String kind, String match, String value,
      Strength strength, String why) {

    boolean matches(String observed) {
      if (observed == null) return false;
      return "contains".equals(match) ? observed.contains(value) : observed.equals(value);
    }
  }

  /**
   * One thing that points at a honeypot.
   *
   * @param source "signature", "behaviour" or "analyst"
   * @param id the signature's id, or the behaviour's name
   * @param honeypot the honeypot a signature names; null for behaviour
   */
  public record Signal(String source, String id, String honeypot, String strength, int points,
      String text) {}

  /** One answer the vote considered, and why. */
  public record Candidate(String label, int score, List<String> reasons) {}

  /**
   * One host's role.
   *
   * @param label {@link #HONEYPOT}, {@link #NOT_HONEYPOT}, an analyst's own; null when its signals
   *     don't settle it
   * @param honeypot which honeypot, when the signatures name one ("Dionaea")
   * @param basis HUMAN when an analyst overrode it or only analyst evidence settled it
   */
  public record HostRole(String host, String label, String honeypot, String basis, int confidence,
      boolean contested, List<Candidate> candidates, List<Signal> signals, String reason,
      String overriddenBy) {

    public boolean isHoneypot() {
      return label != null && !NOT_HONEYPOT.equals(label);
    }

    /** "198.51.100.45 is a Dionaea honeypot". */
    public String described() {
      if (label == null) return null;
      if (NOT_HONEYPOT.equals(label)) return host + " is not a honeypot";
      if (HONEYPOT.equals(label)) {
        return host + " is a " + (honeypot == null ? "" : honeypot + " ") + "honeypot";
      }
      return host + ": " + label;
    }
  }

  /**
   * Every host worth a verdict, honeypots first: a honeypot, a host with two or more signals, or
   * one an analyst spoke to.
   *
   * @param singleSignal hosts with one signature match and nothing else (a stock banner a real
   *     server sends too), counted rather than listed
   * @param serversChecked servers whose banners or certificates were read against the signatures
   */
  public record HoneypotReport(List<HostRole> hosts, int singleSignal, int serversChecked,
      String signaturesVersion) {

    public List<HostRole> honeypots() {
      return hosts.stream().filter(HostRole::isHoneypot).toList();
    }
  }

  private final ServiceBannerLookup banners;
  private final ConversationLookup conversations;
  private final HumanOverrideService overrides;
  private final ManualEvidenceRepository evidence;
  private final ObjectMapper mapper;
  /** Each server's OS from its SYN-ACKs (#1487), to compare with what its banners claim. */
  private final com.tracepcap.analysis.spi.OsFingerprintLookup osFingerprints;

  private volatile SignatureFile signatureFile;

  record SignatureFile(String version, List<Signature> signatures) {}

  public HoneypotReport forFile(UUID fileId) {
    SignatureFile file = signatures();
    Map<String, List<String[]>> observed =
        observations(banners.banners(fileId), conversations.serverCertificates(fileId));
    withOs(observed, osFingerprints == null ? List.of() : osFingerprints.guessesFor(fileId));
    Map<String, List<Signal>> signals = new LinkedHashMap<>();
    observed.forEach((host, seen) -> {
      List<Signal> s = signatureSignals(seen, file.signatures());
      if (!s.isEmpty()) signals.put(host, s);
    });

    Map<String, List<ManualEvidenceEntity>> analyst = new HashMap<>();
    evidence.findByQuestionAndFileId(QUESTION, fileId)
        .forEach(e -> analyst.computeIfAbsent(e.getEntityKey(), k -> new ArrayList<>()).add(e));
    // One query for every override: an override on a host with no signal still answers it.
    Map<String, HumanOverrideEntity> overridden = new HashMap<>();
    overrides.findAll(QUESTION, fileId).forEach(o -> overridden.put(o.getEntityKey(), o));
    Set<String> hosts = new TreeSet<>(signals.keySet());
    hosts.addAll(analyst.keySet());
    hosts.addAll(overridden.keySet());
    // Only servers that sent something to compare: a SYN-ACK's TTL alone checks nothing.
    int checked = (int) observed.values().stream()
        .filter(seen -> seen.stream().anyMatch(o -> !"ttl".equals(o[0]))).count();
    if (hosts.isEmpty()) return new HoneypotReport(List.of(), 0, checked, file.version());

    // Behaviour reads only the hosts already in question, a signature or an analyst's word, and
    // the strongest of them first.
    List<String> examined = hosts.stream()
        .sorted(Comparator.comparing((String h) -> !analyst.containsKey(h) && !overridden.containsKey(h))
            .thenComparing(h -> -signals.getOrDefault(h, List.of()).stream().mapToInt(Signal::points).sum())
            .thenComparing(h -> h))
        .toList();
    List<HostRole> out = new ArrayList<>();
    int single = 0;
    for (int i = 0; i < examined.size(); i++) {
      String host = examined.get(i);
      List<Signal> all = new ArrayList<>(signals.getOrDefault(host, List.of()));
      if (i < MAX_EXAMINED) {
        all.addAll(behaviourSignals(conversations.hostOpenings(fileId, host),
            observed.getOrDefault(host, List.of())));
      }
      HostRole inferred = decide(host, all, analyst.getOrDefault(host, List.of()));
      Optional<HumanOverrideEntity> o = Optional.ofNullable(overridden.get(host));
      if (o.isEmpty() && !analyst.containsKey(host) && inferred.label() == null && all.size() < 2) {
        single++;
        continue;
      }
      out.add(o.map(x -> overridden(inferred, x.getLabel(), x.getRationale(), x.getActor()))
          .orElse(inferred));
    }
    out.sort(Comparator.comparing((HostRole r) -> !r.isHoneypot())
        .thenComparing(r -> -r.confidence()).thenComparing(HostRole::host));
    return new HoneypotReport(List.copyOf(out), single, checked, file.version());
  }

  /**
   * One host's role, whatever it shows: its signatures and behaviour read like {@link #forFile}'s,
   * with no {@value #MAX_EXAMINED}-host cap, plus analyst evidence and any override. A host with no
   * signal still gets an answer (undetermined), so an analyst can mark one the signatures missed.
   */
  public HoneypotReport forHost(UUID fileId, String host) {
    SignatureFile file = signatures();
    // Only this host's rows: opening its drawer doesn't read the whole capture.
    Map<String, List<String[]>> own = observations(banners.banners(fileId, host),
        conversations.serverCertificates(fileId, host));
    withOs(own, osFingerprints == null ? List.of() : osFingerprints.guessesFor(fileId, host));
    List<String[]> seen = own.getOrDefault(host, List.of());
    List<Signal> all = new ArrayList<>(signatureSignals(seen, file.signatures()));
    all.addAll(behaviourSignals(conversations.hostOpenings(fileId, host), seen));
    // The same query and order forFile reads, so the drawer and the Story summary agree on a host
    // with more than one label of the analyst's own.
    HostRole inferred = decide(host, all, evidence.findByQuestionAndFileId(QUESTION, fileId).stream()
        .filter(e -> host.equals(e.getEntityKey())).toList());
    HostRole role = overrides.find(QUESTION, fileId, host)
        .map(o -> overridden(inferred, o.getLabel(), o.getRationale(), o.getActor()))
        .orElse(inferred);
    int checked = seen.stream().anyMatch(o -> !"ttl".equals(o[0])) ? 1 : 0;
    return new HoneypotReport(List.of(role), 0, checked, file.version());
  }

  // ── What each server said ─────────────────────────────────────────────────────────────────

  /**
   * Per server: each (kind, value, port) it sent, banners and certificates both. The certificates
   * come distinct from the database (#1326), not as every TLS conversation.
   */
  static Map<String, List<String[]>> observations(List<Banner> sent, List<ServerCertificate> certs) {
    Map<String, List<String[]>> out = new LinkedHashMap<>();
    for (Banner b : sent) {
      out.computeIfAbsent(b.ip(), k -> new ArrayList<>())
          .add(new String[] {b.kind(), b.value(), Integer.toString(b.port())});
    }
    for (ServerCertificate c : certs) {
      if (c.server() == null || (c.subject() == null && c.issuer() == null)) continue;
      String cert = "subject " + nz(c.subject()) + "; issuer " + nz(c.issuer());
      out.computeIfAbsent(c.server(), k -> new ArrayList<>())
          .add(new String[] {"tls-cert", cert, c.port() == null ? "" : c.port().toString()});
    }
    return out;
  }

  /** What an OS fingerprint row says: "win|Windows 10 or 11". */
  static final String OS_KIND = "os-fingerprint";

  /**
   * Adds each server's OS guess from its SYN-ACKs (#1487) to what it sent, for the mismatch check:
   * only to servers that sent something else, since a fingerprint alone checks nothing. Only a
   * confident (60 or more), specific, exact guess of a known family: a tool's fingerprint isn't an
   * OS, and a fuzzy, generic or weak one is too loose to contradict a banner. Not for an address
   * whose SYN-ACKs start at different TTLs on different ports (a NAT forwarding ports to different
   * machines).
   */
  static void withOs(Map<String, List<String[]>> observed, List<com.tracepcap.analysis.spi.OsFingerprintLookup.OsGuess> guesses) {
    for (var g : guesses) {
      if (!"RESPONSE".equals(g.side()) || g.tool() || g.fuzzy() || g.generic() || g.confidence() < 60) continue;
      if (!"win".equals(g.osClass()) && !"unix".equals(g.osClass())) continue;
      List<String[]> seen = observed.get(g.ip());
      if (seen == null || seen.stream().noneMatch(o -> !"ttl".equals(o[0]))) continue;
      // SYN-ACKs starting at different TTLs on different ports: more than one machine answers
      // for this address (a NAT forwarding ports), so its banners and its fingerprint needn't be one's.
      if (seen.stream().filter(o -> "ttl".equals(o[0])).map(o -> o[1]).distinct().count() > 1) continue;
      if (seen.stream().anyMatch(o -> OS_KIND.equals(o[0]))) continue;
      seen.add(new String[] {OS_KIND, g.osClass() + "|" + g.label(), ""});
    }
  }

  /** The signatures one server matched, each once, strongest first. */
  static List<Signal> signatureSignals(List<String[]> seen, List<Signature> signatures) {
    Map<String, Signal> out = new LinkedHashMap<>();
    for (Signature s : signatures) {
      for (String[] o : seen) {
        if (!s.kind().equals(o[0]) || !s.matches(o[1]) || out.containsKey(s.id())) continue;
        String port = o[2].isEmpty() ? "" : " on port " + o[2];
        out.put(s.id(), new Signal("signature", s.id(), s.honeypot(), s.strength().name(),
            s.strength().points, KIND_LABEL.getOrDefault(s.kind(), s.kind()) + " \"" + o[1] + "\"" + port
                + ": " + s.why()));
      }
    }
    return out.values().stream()
        .sorted(Comparator.comparingInt(Signal::points).reversed()).toList();
  }

  private static final Map<String, String> KIND_LABEL = Map.of(
      "ssh-banner", "SSH banner",
      "ssh-hassh", "SSH key exchange (HASSH)",
      "ftp-banner", "FTP greeting",
      "http-server", "HTTP Server header",
      "smb-os", "SMB native OS",
      "smb-server-name", "SMB server name",
      "mysql-version", "MySQL version",
      "tls-cert", "TLS certificate");

  // ── How it behaves ────────────────────────────────────────────────────────────────────────

  static List<Signal> behaviourSignals(HostOpenings h, List<String[]> seen) {
    List<Signal> out = new ArrayList<>();
    long opened = h.opened(), answered = h.answered(), answeredPorts = h.answeredPorts();
    long known = opened + answered;
    if (h.openers() >= FAN_IN_OPENERS && known > 0 && (double) opened / known <= FAN_OUT_SHARE) {
      out.add(new Signal("behaviour", "fan-in", null, Strength.WEAK.name(), Strength.WEAK.points,
          h.openers() + " hosts opened " + answered + " conversations to it; it opened "
              + (opened == 0 ? "none" : opened) + ": a decoy draws connections and starts none"));
    }
    if (answeredPorts >= MANY_PORTS) {
      out.add(new Signal("behaviour", "many-services", null, Strength.MEDIUM.name(),
          Strength.MEDIUM.points, "it answered on " + answeredPorts
              + " ports: a real server exposes a few, a low-interaction honeypot emulates many"));
    }
    // Its banners against its TCP stack (#1487): a Windows SMB or IIS server whose SYN-ACKs are a
    // Unix stack's, or an Ubuntu / Debian SSH or Apache whose are Windows'. What a low-interaction
    // honeypot on Linux emulating Windows (Dionaea) looks like. Samba on Linux, or a proxy in front,
    // would do it too, so it's medium, not strong.
    String[] os = seen.stream().filter(o -> OS_KIND.equals(o[0])).findFirst().orElse(null);
    String claims = claimedFamily(seen);
    if (os != null && claims != null) {
      String[] cl = os[1].split("\\|", 2);
      String stack = cl[0];
      String label = cl.length > 1 ? cl[1] : stack;
      if (("win".equals(claims) && "unix".equals(stack)) || ("unix".equals(claims) && "win".equals(stack))) {
        out.add(new Signal("behaviour", "os-mismatch", null, Strength.MEDIUM.name(), Strength.MEDIUM.points,
            "its banners say " + ("win".equals(claims) ? "Windows" : "Linux / Unix") + ", but its TCP handshake is "
                + label + "'s, from its SYN-ACKs' fingerprint (Samba on Linux, or a proxy in front, would do this too)"));
      }
      // A fingerprint of a known family settles it either way; anything else, the TTL rule below.
      if ("win".equals(stack) || "unix".equals(stack)) return out;
    }
    // Without a fingerprint, the TTL alone: a Windows SMB server answering with a Unix stack's TTL.
    boolean windowsSmb = seen.stream().anyMatch(o -> "smb-os".equals(o[0]) && o[1].startsWith("Windows"));
    boolean unixTtl = seen.stream().anyMatch(o -> "ttl".equals(o[0]) && "64".equals(o[1]));
    boolean windowsTtl = seen.stream().anyMatch(o -> "ttl".equals(o[0]) && "128".equals(o[1]));
    if (windowsSmb && unixTtl && !windowsTtl) {
      out.add(new Signal("behaviour", "os-mismatch", null, Strength.WEAK.name(), Strength.WEAK.points,
          "its SMB says Windows, but its packets start with TTL 64, as Linux and Unix stacks do"
              + " (Windows uses 128; Samba on Linux would do this too)"));
    }
    return out;
  }

  /**
   * The OS family a server's banners claim: {@code win} for a Windows SMB native OS or an IIS HTTP
   * server, {@code unix} for an SSH or HTTP banner naming Ubuntu, Debian, CentOS, Red Hat or Linux;
   * null when they claim none, or both.
   */
  static String claimedFamily(List<String[]> seen) {
    boolean win = false;
    boolean unix = false;
    for (String[] o : seen) {
      String v = o[1] == null ? "" : o[1].toLowerCase(java.util.Locale.ROOT);
      switch (o[0]) {
        case "smb-os" -> win |= v.startsWith("windows");
        case "http-server" -> {
          win |= v.contains("microsoft-iis");
          unix |= v.matches(".*\\((ubuntu|debian|centos|red hat|fedora|unix)\\).*");
        }
        case "ssh-banner" -> unix |= v.matches(".*(ubuntu|debian|centos|fedora|raspbian|freebsd).*");
        default -> { }
      }
    }
    return win == unix ? null : win ? "win" : "unix";
  }

  // ── The vote ──────────────────────────────────────────────────────────────────────────────

  /** The machine's verdict on one host, after analyst evidence adds its weight. */
  static HostRole decide(String host, List<Signal> signals, List<ManualEvidenceEntity> analyst) {
    int machine = Math.min(100, signals.stream().mapToInt(Signal::points).sum());
    boolean signature = signals.stream().anyMatch(s -> "signature".equals(s.source()));
    String honeypot = named(signals);
    List<String> reasons = new ArrayList<>(signals.stream().map(Signal::text).toList());
    int forIt = machine, against = 0;
    List<String> againstReasons = new ArrayList<>();
    List<Signal> all = new ArrayList<>(signals);
    String ownLabel = null;
    int analystPoints = 0;
    for (ManualEvidenceEntity e : analyst) {
      String label = canonical(e.getLabel());
      String text = "analyst evidence: " + e.getReason();
      if (NOT_HONEYPOT.equals(label)) {
        against += e.getWeight();
        againstReasons.add(text);
      } else {
        forIt += e.getWeight();
        analystPoints += e.getWeight();
        reasons.add(text);
        if (!HONEYPOT.equals(label)) ownLabel = label;
        all.add(new Signal("analyst", "evidence", null, null, e.getWeight(), text));
      }
    }
    forIt = Math.min(100, forIt);
    against = Math.min(100, against);
    boolean analystFor = all.size() > signals.size();
    // Two signals, one a signature (or an analyst's word), and enough points between them. The
    // two-signal rule guards against a real server's stock banner; an analyst's own evidence is
    // their word, not a banner, so enough of it settles the host alone.
    boolean concluded = forIt > against && forIt >= CONCLUDE
        && ((all.size() >= 2 && (signature || analystFor)) || Math.min(100, analystPoints) >= CONCLUDE);

    List<Candidate> candidates = new ArrayList<>();
    if (forIt > 0) candidates.add(new Candidate(HONEYPOT, forIt, List.copyOf(reasons)));
    if (against > 0) candidates.add(new Candidate(NOT_HONEYPOT, against, List.copyOf(againstReasons)));
    candidates.sort(Comparator.comparingInt(Candidate::score).reversed());
    boolean contested = candidates.size() > 1
        && candidates.get(0).score() - candidates.get(1).score() < CONTESTED_MARGIN;

    if (against > forIt && against > 0) {
      return new HostRole(host, NOT_HONEYPOT, null, "HUMAN", against, contested, candidates, all,
          String.join("; ", againstReasons), null);
    }
    if (!concluded) {
      // Only analyst evidence, short of settling it, is theirs; nothing at all is no one's word.
      String basis = signals.isEmpty() && !analyst.isEmpty() ? "HUMAN" : "MACHINE";
      return new HostRole(host, null, honeypot, basis, forIt,
          contested, candidates, all, notEnough(all, signature, forIt), null);
    }
    String basis = signals.isEmpty() ? "HUMAN" : "MACHINE";
    return new HostRole(host, ownLabel != null && signals.isEmpty() ? ownLabel : HONEYPOT, honeypot,
        basis, Math.min(95, forIt), contested, candidates, all, String.join("; ", reasons), null);
  }

  /** Why a host's signals fall short. */
  static String notEnough(List<Signal> signals, boolean signature, int points) {
    if (signals.isEmpty()) {
      return "nothing it sent matches a honeypot signature, and it doesn't behave like a decoy";
    }
    if (signals.stream().allMatch(s -> "analyst".equals(s.source()))) {
      return "only analyst evidence, worth " + points + " points of the " + CONCLUDE + " it needs";
    }
    if (signals.size() < 2) {
      return "one signal only, and a real server can show it too: a honeypot needs two";
    }
    if (!signature) return "how it behaves fits a decoy, but nothing it sent matches a honeypot";
    return "its signals add up to " + points + " points of the " + CONCLUDE + " a honeypot needs";
  }

  /** The honeypot the strongest signatures name, by their points. */
  static String named(List<Signal> signals) {
    Map<String, Integer> byName = new LinkedHashMap<>();
    signals.stream().filter(s -> s.honeypot() != null)
        .forEach(s -> byName.merge(s.honeypot(), s.points(), Integer::sum));
    return byName.entrySet().stream().max(Map.Entry.comparingByValue()).map(Map.Entry::getKey)
        .orElse(null);
  }

  /** An analyst's answer, which wins outright; the machine's candidates and signals stay. */
  static HostRole overridden(HostRole inferred, String label, String rationale, String actor) {
    String shown = canonical(label);
    String reason = rationale == null || rationale.isBlank() ? "set by an analyst" : rationale.trim();
    return new HostRole(inferred.host(), shown, NOT_HONEYPOT.equals(shown) ? null : inferred.honeypot(),
        "HUMAN", 100, false, inferred.candidates(), inferred.signals(), reason, actor);
  }

  /** Words that mean "not a honeypot", however an analyst typed them. */
  private static final Set<String> NOT_WORDS =
      Set.of("not a honeypot", "not honeypot", "not", "no", "false", "real", "real server");

  /**
   * An analyst's label in the vote's terms: {@link #HONEYPOT}, {@link #NOT_HONEYPOT}, or their own
   * words, which name what it is (a "T-Pot sensor") and so count as a honeypot.
   */
  static String canonical(String label) {
    if (label == null || label.isBlank()) return HONEYPOT;
    String l = label.trim();
    if (NOT_WORDS.contains(l.toLowerCase(java.util.Locale.ROOT))) return NOT_HONEYPOT;
    if (HONEYPOT.equalsIgnoreCase(l) || "yes".equalsIgnoreCase(l)) return HONEYPOT;
    return l;
  }

  // ── The signature file ────────────────────────────────────────────────────────────────────

  SignatureFile signatures() {
    SignatureFile f = signatureFile;
    if (f == null) {
      f = load(mapper);
      signatureFile = f;
    }
    return f;
  }

  static SignatureFile load(ObjectMapper mapper) {
    try (InputStream in = HoneypotRoleService.class.getClassLoader().getResourceAsStream(SIGNATURES)) {
      if (in == null) throw new IllegalStateException(SIGNATURES + " is missing");
      JsonNode root = mapper.readTree(in);
      List<Signature> out = new ArrayList<>();
      Set<String> ids = new LinkedHashSet<>();
      for (JsonNode s : root.path("signatures")) {
        String id = s.path("id").asText();
        if (!ids.add(id)) throw new IllegalStateException("duplicate honeypot signature " + id);
        out.add(new Signature(id, s.path("honeypot").asText(), s.path("kind").asText(),
            s.path("match").asText("equals"), s.path("value").asText(),
            Strength.valueOf(s.path("strength").asText().toUpperCase(java.util.Locale.ROOT)),
            s.path("why").asText()));
      }
      return new SignatureFile(root.path("version").asText(null), List.copyOf(out));
    } catch (java.io.IOException e) {
      throw new IllegalStateException("unreadable " + SIGNATURES, e);
    }
  }

  private static String nz(String s) {
    return s == null ? "" : s;
  }
}
