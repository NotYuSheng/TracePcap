package com.tracepcap.common.net;

import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * What kind of organisation owns an address, read from its GeoIP org name (#295): a VPN provider,
 * a big cloud or CDN brand, rentable hosting (VPS, datacentre), a telco / ISP, a university or a government.
 *
 * <p>Offline and approximate: it matches the org name ("AS16509 Amazon.com, Inc.") against
 * keyword lists, so an org it doesn't know is {@link #UNKNOWN}, never guessed. It is derived when
 * read, not stored, so improving a list applies to every capture already analysed.
 *
 * <p>The one owner of this concept: code that asks "is this a cloud/CDN destination" uses {@link
 * #classify} (or {@link #isCdn}), not a private brand list.
 */
public enum OrgKind {
  VPN("a VPN or proxy provider", "whoever is behind it is somewhere else"),
  CDN("a big cloud or CDN provider", "traffic there is usually an ordinary service"),
  HOSTING("rentable hosting (VPS or datacentre)", "anyone can run a server there"),
  ISP("an ISP", "often a home or mobile connection"),
  EDUCATION("a university or school network", ""),
  GOVERNMENT("a government network", ""),
  UNKNOWN("", "");

  private final String phrase;
  private final String meaning;

  OrgKind(String phrase, String meaning) {
    this.phrase = phrase;
    this.meaning = meaning;
  }

  /**
   * The kind for a sentence: "rentable hosting (VPS or datacentre)". Every prose surface (the
   * story, the checks' reasoning, reports, LLM prompts) uses this, so they all say the same; the
   * frontend's words live in {@code utils/orgKind.ts}.
   */
  public String phrase() {
    return phrase;
  }

  /** What the kind means for a reader weighing it, or "" when it adds nothing. */
  public String meaning() {
    return meaning;
  }

  /** "It is rentable hosting (VPS or datacentre): anyone can run a server there." or "". */
  public String sentence() {
    if (phrase.isEmpty()) return "";
    return "It is " + phrase + (meaning.isEmpty() ? "." : ": " + meaning + ".");
  }

  /** The kind named by {@link #label}, or UNKNOWN for null or anything else. */
  public static OrgKind of(String label) {
    if (label == null) return UNKNOWN;
    try {
      return valueOf(label);
    } catch (IllegalArgumentException e) {
      return UNKNOWN;
    }
  }

  // Brands are matched as substrings of the lower-cased name, with and without spaces
  // ("Digital Ocean" and "DigitalOcean"); tokens are matched as whole words only, so a short
  // name ("aws", "meta", "ovh") can't swallow an unrelated org that happens to contain it.

  private static final List<String> VPN_BRANDS =
      List.of(
          "nordvpn", "expressvpn", "mullvad", "protonvpn", "proton ag", "surfshark", "torguard",
          "hidemyass", "windscribe", "privateinternetaccess", "cyberghost", "ipvanish",
          "purevpn", "hotspotshield", "tunnelbear", "vyprvpn", "golden frog", "privado",
          "perfect privacy", "tor exit", "torservers", "packethub");

  private static final Set<String> VPN_TOKENS = Set.of("vpn", "tor", "proxy");

  /**
   * The big cloud, CDN and content brands: traffic there is almost always an ordinary service.
   * Matching the data-transfer question's old list exactly, so a bulk upload there isn't a finding.
   */
  private static final List<String> CDN_BRANDS =
      List.of(
          "cloudflare", "cloudfront", "fastly", "akamai", "edgecast", "limelight", "cachefly",
          "incapsula", "stackpath", "cdn77", "level3", "github", "microsoft azure");

  private static final Set<String> CDN_TOKENS =
      Set.of(
          // Not "azure" alone: "Azure Technology Co." is an unrelated Hong Kong host.
          "aws", "amazon", "google", "microsoft", "apple", "netflix", "meta", "facebook",
          "lumen", "oracle", "cdn");

  /**
   * Rentable servers: VPS, dedicated and datacentre space. Kept apart from {@link #CDN} on
   * purpose: anyone can rent one, so they routinely host C2 and exfil endpoints.
   */
  private static final List<String> HOSTING_BRANDS =
      List.of(
          "digitalocean", "linode", "vultr", "choopa", "hetzner", "leaseweb", "contabo",
          "scaleway", "online s.a.s", "alibaba", "tencent cloud", "rackspace", "hostinger",
          "godaddy", "bluehost", "ionos", "m247", "psychz", "quadranet", "colocrossing",
          "hostwinds", "kamatera", "upcloud", "gcore", "g-core", "netlify", "vercel", "heroku",
          "fly.io", "hivelocity", "fdcservers", "the constant company", "frantech", "tier.net",
          "cyber wurx", "internap", "unified layer", "host europe", "strato ag", "hostroyale",
          "cloudferro", "evoxt", "hyonix",
          // Generic words safe to match inside a name ("RouterHosting", "FDCservers").
          "hosting", "servers", "data center", "data centre");

  private static final Set<String> HOSTING_TOKENS =
      Set.of(
          "ovh", "ovhcloud", "host", "datacenter", "datacentre", "colo", "colocation", "cloud",
          "server", "vps");

  private static final List<String> ISP_BRANDS =
      List.of(
          "telstra", "singtel", "starhub", "m1 limited", "at&t", "verizon", "deutsche telekom",
          "orange s.a", "comcast", "charter communications", "spectrum", "cox communications",
          "vodafone", "telefonica", "t-mobile", "british telecom", "virgin media", "sky uk",
          "bharti airtel", "reliance jio", "china telecom", "china unicom", "china mobile",
          "softbank", "korea telecom", "sk broadband", "rogers communications", "bell canada",
          "swisscom", "telia", "telenor", "free sas", "bouygues",
          "maxis", "celcom", "pldt", "globe telecom", "true internet", "viettel", "chunghwa",
          "rostelecom", "centurylink", "cogent", "hurricane electric", "gtt communications",
          "colt technology", "windstream", "videotron", "kyivstar", "chinanet", "glasfaser",
          "netcologne", "uninet", "pacific internet", "internet initiative japan",
          "provedor de internet", "versatel",
          // Inside a name too ("Kursktelecom", "Magyar Telekom").
          "telecom", "telekom");

  private static final Set<String> ISP_TOKENS =
      Set.of(
          // Not "internet": it names exchanges, registries and consortia as often as ISPs.
          "telecomunicacoes", "telco", "broadband", "isp", "cable", "wireless", "mobile",
          "cellular", "dsl", "fiber", "fibre", "ntt", "kddi", "telus", "optus", "tpg", "rcn");

  private static final List<String> EDUCATION_BRANDS =
      List.of(
          "university", "universit", "college", "institute of technology", "school",
          "forschungsnetz", "research and education", "academic network");

  private static final Set<String> EDUCATION_TOKENS = Set.of("edu", "academic", "education");

  private static final List<String> GOVERNMENT_BRANDS =
      List.of("government", "ministry", "department of", "federal", "national agency");

  private static final Set<String> GOVERNMENT_TOKENS = Set.of("gov", "govt", "dod", "dnic");

  /** The kind of org that owns an address; {@link #UNKNOWN} for null, blank or unmatched. */
  public static OrgKind classify(String org) {
    if (org == null || org.isBlank()) return UNKNOWN;
    String lower = org.toLowerCase(Locale.ROOT);
    String despaced = lower.replace(" ", "");
    Set<String> tokens = new HashSet<>(Arrays.asList(lower.split("[^a-z0-9]+")));
    // Most specific first: a VPN often rents from a host, and a university runs its own network.
    if (matches(lower, despaced, tokens, VPN_BRANDS, VPN_TOKENS)) return VPN;
    if (matches(lower, despaced, tokens, EDUCATION_BRANDS, EDUCATION_TOKENS)) return EDUCATION;
    if (matches(lower, despaced, tokens, GOVERNMENT_BRANDS, GOVERNMENT_TOKENS)) return GOVERNMENT;
    if (matches(lower, despaced, tokens, CDN_BRANDS, CDN_TOKENS)) return CDN;
    if (matches(lower, despaced, tokens, HOSTING_BRANDS, HOSTING_TOKENS)) return HOSTING;
    if (matches(lower, despaced, tokens, ISP_BRANDS, ISP_TOKENS)) return ISP;
    return UNKNOWN;
  }

  /**
   * A big cloud or CDN brand: traffic there is usually an ordinary service. Null (unattributed)
   * is not: an address nobody owns up to stays worth a look.
   */
  public static boolean isCdn(String org) {
    return classify(org) == CDN;
  }

  /** The kind as the API sends it, or null when unknown (the client shows nothing). */
  public static String label(String org) {
    OrgKind kind = classify(org);
    return kind == UNKNOWN ? null : kind.name();
  }

  private static boolean matches(
      String lower, String despaced, Set<String> tokens, List<String> brands, Set<String> words) {
    for (String brand : brands) {
      if (lower.contains(brand) || despaced.contains(brand.replace(" ", ""))) return true;
    }
    for (String word : words) {
      if (tokens.contains(word)) return true;
    }
    return false;
  }
}
