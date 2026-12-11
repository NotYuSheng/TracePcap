package com.tracepcap.knowledge.service;

import com.tracepcap.analysis.spi.ConversationLookup;
import com.tracepcap.analysis.spi.ServiceBannerLookup;
import com.tracepcap.common.attack.AttackTag;
import com.tracepcap.common.net.IpAddress;
import com.tracepcap.common.time.ServerTime;
import com.tracepcap.knowledge.contributor.C2Corroboration;
import com.tracepcap.knowledge.contributor.IdsAlertRecordContributor;
import com.tracepcap.knowledge.spi.Answer;
import com.tracepcap.knowledge.spi.Grade;
import java.net.URI;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

/**
 * A capture's indicators of compromise (#1489), for a STIX 2.1 bundle or a block list. Only from
 * answered checks: the C2 servers (and the URLs, server names and TLS / SSH fingerprints of the
 * traffic with them), remote-access servers, and downloaded files. Never every address in the
 * capture. Each carries a confidence, where it came from, and when it was seen.
 *
 * <p>Only what lies outside the network: an address inside it, a loopback or link-local one, or a
 * URL or name pointing at one ("localhost", a honeypot fetching from itself) is left out, since a
 * block list must never take it.
 */
@Service
@RequiredArgsConstructor
public class IndicatorService {

  /** What an indicator is: STIX's names where STIX has one. */
  public enum Type { IPV4_ADDR, IPV6_ADDR, DOMAIN_NAME, URL, FILE_SHA256, JA3, JA4, HASSH }

  /**
   * One indicator.
   *
   * @param confidence 0 to 100, STIX's scale
   * @param sources what concluded it ("C2, from an IDS rule"), one per answer that named it
   * @param firstSeen null when not known
   * @param malware the malware families the C2 answer names
   * @param techniques ATT&amp;CK technique ids the same checks tagged on the capture
   */
  public record Indicator(
      Type type, String value, int confidence, List<String> sources, Instant firstSeen, Instant lastSeen,
      List<String> malware, List<String> techniques) {}

  /** A client fingerprint: context, not a verdict (shared by every host with the same TLS stack). */
  static final int CONTEXT_CONFIDENCE = 30;

  /** A server name seen on the address: it may be a CDN's, hosting other sites. */
  static final int SNI_CONFIDENCE = 40;

  /** Fingerprints and server names read per address, at most this many conversations each. */
  static final int MAX_FLOWS_PER_ADDRESS = 2000;

  private static final Pattern REQUEST = Pattern.compile("^(?:[A-Z]+ )?(\\S+?)(?: \\(\\d+×\\))?$");

  private final InvestigationOrchestrator investigation;
  private final AttackOverview attackOverview;
  private final ConversationLookup conversations;
  private final ServiceBannerLookup banners;
  private final com.tracepcap.common.net.LocalityPolicy locality;

  public List<Indicator> forFile(UUID fileId) {
    var report = investigation.investigate(fileId);
    List<Answer> answers = AttackTagging.answers(report);
    List<AttackTag> tags = attackOverview.tactics(fileId, report).stream()
        .flatMap(s -> s.techniques().stream()).map(AttackTagging.TechniqueEvidence::tag).toList();
    Builder b = new Builder(locality.currentRules());
    for (Answer a : answers) {
      List<String> techniques = techniquesOf(a.question(), tags);
      switch (a.question()) {
        case "c2" -> c2(b, a, techniques, fileId);
        case "honeypot-c2" -> {
          for (String address : CheckTechniques.c2Addresses(a)) {
            b.address(address, 60, "C2 of a honeypot's attacker", null, null, List.of(), techniques);
            traffic(b, fileId, address, 60, "traffic with a honeypot's C2", techniques);
          }
        }
        case "remote-access" -> {
          Object external = a.attributes().get("external");
          if (external == null) break;
          String source = "remote-access server" + (a.attributes().get("tool") != null ? " (" + a.attributes().get("tool") + ")" : "");
          b.address(String.valueOf(external), 60, source, time(a.attributes().get("firstSeen")), null, List.of(), techniques);
          traffic(b, fileId, String.valueOf(external), 60, "traffic with a " + source, techniques);
        }
        case "downloads" -> download(b, a, techniques);
        default -> { }
      }
    }
    return b.result();
  }

  private void c2(Builder b, Answer a, List<String> techniques, UUID fileId) {
    Map<String, Object> at = a.attributes();
    Object address = at.get("address");
    if (address == null) return;
    boolean suspected = C2Corroboration.SUSPECTED.equals(at.get("conclusion"));
    int confidence = suspected ? 40 : a.grade() == Grade.MEASURED ? 90 : 80;
    String source = suspected ? "suspected C2 (corroborated, no IDS rule)" : "C2, from an IDS rule";
    List<String> malware = at.get("malware") instanceof Collection<?> c ? c.stream().map(String::valueOf).toList() : List.of();
    Instant first = time(at.getOrDefault(IdsAlertRecordContributor.FIRST_ALERT, at.get("firstSeen")));
    Instant last = time(at.get(IdsAlertRecordContributor.LAST_ALERT));
    b.address(String.valueOf(address), confidence, source, first, last, malware, techniques);
    if (at.get("requests") instanceof Collection<?> requests) {
      for (Object r : requests) {
        String url = urlOf(String.valueOf(r));
        if (url == null) continue;
        b.add(Type.URL, url, confidence, "URL an IDS alert on the C2 fired on", first, last, malware, techniques);
        String host = hostOf(url);
        if (host != null && IpAddress.parse(host).isEmpty()) {
          b.add(Type.DOMAIN_NAME, host, confidence, "host of a C2 URL", first, last, malware, techniques);
        }
      }
    }
    traffic(b, fileId, String.valueOf(address), suspected ? 40 : 70, "traffic with the C2", techniques, malware);
  }

  private void download(Builder b, Answer a, List<String> techniques) {
    Map<String, Object> at = a.attributes();
    Object sha = at.get("sha256");
    if (sha == null) return; // the "N more files" summary answer
    String what = at.get("decoy") != null ? "file a honeypot caught" : "file downloaded by " + at.get("host");
    b.add(Type.FILE_SHA256, String.valueOf(sha).toLowerCase(), 60, what + (at.get("name") != null ? " (" + at.get("name") + ")" : ""),
        null, null, List.of(), techniques);
    if (at.get("url") != null) {
      b.add(Type.URL, String.valueOf(at.get("url")), 50, "URL a file was downloaded from", null, null, List.of(), techniques);
    }
  }

  /** The server names and TLS / SSH fingerprints of the traffic with an address. */
  private void traffic(Builder b, UUID fileId, String address, int confidence, String source, List<String> techniques) {
    traffic(b, fileId, address, confidence, source, techniques, List.of());
  }

  private void traffic(
      Builder b, UUID fileId, String address, int confidence, String source, List<String> techniques, List<String> malware) {
    for (var c : conversations.conversationFactsForIp(fileId, address, MAX_FLOWS_PER_ADDRESS)) {
      var tls = c.tls();
      if (tls == null) continue;
      Instant first = c.flow().startTime() == null ? null : ServerTime.toInstant(c.flow().startTime());
      Instant last = c.flow().endTime() == null ? null : ServerTime.toInstant(c.flow().endTime());
      // The client's fingerprint is the victim's TLS stack, often a stock one every Windows host or
      // browser shares; and a server name on a CDN address may be any site it hosts. So both are
      // context, at low confidence ("anomalous", not "malicious"), never a blocking indicator.
      if (notBlank(tls.ja3Client())) b.add(Type.JA3, tls.ja3Client(), CONTEXT_CONFIDENCE, "JA3 of the client in " + source, first, last, malware, techniques);
      if (notBlank(tls.ja4Client())) b.add(Type.JA4, tls.ja4Client(), CONTEXT_CONFIDENCE, "JA4 of the client in " + source, first, last, malware, techniques);
      if (notBlank(tls.hostname()) && IpAddress.parse(tls.hostname().trim()).isEmpty()) {
        b.add(Type.DOMAIN_NAME, tls.hostname().trim().toLowerCase(), Math.min(confidence, SNI_CONFIDENCE), "server name in " + source, first, last, malware, techniques);
      }
    }
    for (var banner : banners.banners(fileId, address)) {
      if ("ssh-hassh".equals(banner.kind()) && notBlank(banner.value())) {
        b.add(Type.HASSH, banner.value(), confidence, "HASSH of the SSH server in " + source, null, null, malware, techniques);
      }
    }
  }

  /** The techniques the checks that gave this answer tagged on the capture. */
  static List<String> techniquesOf(String question, List<AttackTag> tags) {
    Set<String> out = new TreeSet<>();
    for (AttackTag t : tags) {
      if (t.source() == AttackTag.Source.CHECK && t.techniqueId() != null && t.basis() != null
          && (t.basis().equals(question) || t.basis().startsWith(question + ":"))) {
        out.add(t.techniqueId());
      }
    }
    return List.copyOf(out);
  }

  /** "POST http://x/y (65×)" → "http://x/y"; null when it isn't a URL. */
  static String urlOf(String request) {
    Matcher m = REQUEST.matcher(request.trim());
    if (!m.matches()) return null;
    String url = m.group(1);
    return url.matches("(?i)^https?://.+") ? url : null;
  }

  /** The URL's host, lower-cased; a space or an underscore in it doesn't lose it. */
  static String hostOf(String url) {
    try {
      URI u = URI.create(url.trim().replace(" ", "%20"));
      String host = u.getHost();
      if (host == null && u.getRawAuthority() != null) {
        // getHost() is null for a name java.net.URI rejects ("my_host"): take it from the authority.
        host = u.getRawAuthority().replaceFirst("^.*@", "").replaceFirst(":\\d+$", "");
      }
      return host == null || host.isBlank() ? null : host.replaceAll("^\\[|]$", "").toLowerCase();
    } catch (IllegalArgumentException e) {
      return null;
    }
  }

  static Instant time(Object value) {
    if (value == null) return null;
    if (value instanceof LocalDateTime t) return ServerTime.toInstant(t);
    try {
      return ServerTime.toInstant(ServerTime.parse(String.valueOf(value)));
    } catch (RuntimeException e) {
      return null;
    }
  }

  private static boolean notBlank(String s) {
    return s != null && !s.isBlank();
  }

  /**
   * Whether a host (an address or a name) lies outside the network, so it can be an indicator: not
   * inside it, loopback, link-local or unspecified, and not "localhost" or a ".local" name.
   */
  static boolean outside(String host, com.tracepcap.common.net.LocalityRules rules) {
    if (host == null || host.isBlank()) return false;
    String h = host.trim().toLowerCase();
    var ip = IpAddress.parse(h);
    if (ip.isEmpty()) {
      return !(h.equals("localhost") || h.endsWith(".localhost") || h.endsWith(".local"));
    }
    IpAddress a = ip.get();
    return !(a.isLoopback() || a.isLinkLocal() || a.isUnspecified() || a.isLocal(rules));
  }

  /** Merges what several answers say of one indicator: the highest confidence, the widest span. */
  static final class Builder {
    private final Map<String, Indicator> byKey = new LinkedHashMap<>();
    private final com.tracepcap.common.net.LocalityRules rules;

    Builder(com.tracepcap.common.net.LocalityRules rules) {
      this.rules = rules;
    }

    void address(String address, int confidence, String source, Instant first, Instant last,
        List<String> malware, List<String> techniques) {
      String a = address.trim();
      var ip = IpAddress.parse(a);
      Type type = ip.isEmpty() ? Type.DOMAIN_NAME : ip.get().isIpv6() ? Type.IPV6_ADDR : Type.IPV4_ADDR;
      add(type, ip.map(IpAddress::text).orElse(a.toLowerCase()), confidence, source, first, last, malware, techniques);
    }

    void add(Type type, String value, int confidence, String source, Instant first, Instant last,
        List<String> malware, List<String> techniques) {
      // Never an address or name inside the network, whatever the answer said.
      String host = switch (type) {
        case IPV4_ADDR, IPV6_ADDR, DOMAIN_NAME -> value;
        case URL -> hostOf(value);
        default -> "";
      };
      if (host != null && !host.isEmpty() && !outside(host, rules)) return;
      if (type == Type.URL && host == null) return;
      String key = type + "|" + value;
      Indicator was = byKey.get(key);
      if (was == null) {
        byKey.put(key, new Indicator(type, value, confidence, List.of(source), first, last, List.copyOf(malware), List.copyOf(techniques)));
        return;
      }
      Set<String> sources = new LinkedHashSet<>(was.sources());
      sources.add(source);
      Set<String> mal = new LinkedHashSet<>(was.malware());
      mal.addAll(malware);
      Set<String> tech = new TreeSet<>(was.techniques());
      tech.addAll(techniques);
      byKey.put(key, new Indicator(type, value, Math.max(confidence, was.confidence()), List.copyOf(sources),
          min(was.firstSeen(), first), max(was.lastSeen(), last), List.copyOf(mal), List.copyOf(tech)));
    }

    List<Indicator> result() {
      List<Indicator> out = new ArrayList<>(byKey.values());
      out.sort(java.util.Comparator.comparing(Indicator::type).thenComparing(i -> -i.confidence()).thenComparing(Indicator::value));
      return out;
    }

    private static Instant min(Instant a, Instant b) {
      return a == null ? b : b == null ? a : a.isBefore(b) ? a : b;
    }

    private static Instant max(Instant a, Instant b) {
      return a == null ? b : b == null ? a : a.isAfter(b) ? a : b;
    }
  }
}
