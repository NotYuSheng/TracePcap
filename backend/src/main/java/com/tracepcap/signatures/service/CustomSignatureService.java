package com.tracepcap.signatures.service;

import com.tracepcap.common.net.CidrBlock;
import com.tracepcap.analysis.service.PcapParserService;
import com.tracepcap.analysis.spi.PacketLookup;
import com.tracepcap.analysis.spi.SignatureApplier;
import com.tracepcap.signatures.entity.DetectionRuleEntity;
import com.tracepcap.signatures.repository.DetectionRuleRepository;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

/**
 * Applies the enabled global detection rules (#925, stored in {@code detection_rules}) to each
 * conversation after nDPI enrichment. Matched rule names are appended to the conversation's {@code
 * customSignatures} list, making them visible in the UI alongside nDPI's built-in risk flags.
 *
 * <p>The rules are read from the database on every analysis run, so an edit applies to the next
 * analysis without a restart. Each rule is handed to the matcher in the same map shape the old
 * {@code signatures.yml} used (see {@link RuleCodec}), so matching is unchanged.
 *
 * <p>Supported match fields (all optional; a rule fires when ALL specified fields match):
 *
 * <ul>
 *   <li>{@code ip} — exact match against srcIp OR dstIp
 *   <li>{@code cidr} — CIDR range match against srcIp OR dstIp (e.g. {@code 10.0.0.0/8})
 *   <li>{@code srcPort} — exact match against source port
 *   <li>{@code dstPort} — exact match against destination port
 *   <li>{@code ja3} — exact match against ja3Client OR ja3Server
 *   <li>{@code hostname}— exact or wildcard match against SNI hostname (e.g. {@code *.evil.com})
 *   <li>{@code app} — case-insensitive match against nDPI appName
 *   <li>{@code protocol} — case-insensitive match against transport/network protocol (e.g. TCP,
 *       UDP, ICMP)
 * </ul>
 *
 * <p>Top-level rule keys (alongside {@code match}):
 *
 * <ul>
 *   <li>{@code payload_contains} — list of {@code {ascii: "..."}} or {@code {hex: "..."}} entries;
 *       OR-matched by default, AND-matched when {@code match_all: true} is set on the rule.
 *   <li>{@code payload_regex} — list of {@code {pattern: "..."}} entries (standard Java regex
 *       applied against the ASCII/UTF-8 decoded payload); supports optional {@code
 *       case_insensitive: true} per entry. Uses the same {@code match_all} flag as {@code
 *       payload_contains}. Payloads are capped at {@value #MAX_REGEX_PAYLOAD_BYTES} bytes per
 *       packet, which bounds the per-packet cost of a match.
 * </ul>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class CustomSignatureService implements SignatureApplier {

  static final int MAX_REGEX_PAYLOAD_BYTES = 65536;

  private final Map<String, Pattern> patternCache = new ConcurrentHashMap<>();

  // Payloads are read from the database rather than held in memory by ConversationInfo — parsing
  // streams packets straight to the database now (#779), so by the time signature matching runs
  // (stage 4, after parsing) every packet already has a home there. Nullable in practice only for
  // the reflective unit tests exercising payloadContainsMatch/payloadRegexMatch directly, which
  // never reach the lines that use it.
  private final PacketLookup packetLookup;

  // Nullable only for the reflective unit tests of the payload matchers, which never load rules.
  private final DetectionRuleRepository ruleRepository;
  private final RuleSync ruleSync;

  /**
   * Evaluates all loaded rules against each conversation in a single pass: appends matched rule
   * names to the conversation's {@code customSignatures} list in-place, and returns the device-type
   * overrides derived from those matches.
   *
   * <p>The rules file is loaded once here and reused for both outputs, so callers no longer need a
   * separate {@code getDeviceTypeOverrides} call (which re-read and re-parsed the file).
   *
   * <p>Device-type override example YAML:
   *
   * <pre>
   * - name: my_cctv
   *   device_type: "CCTV Camera"
   *   match:
   *     ip: "192.168.1.50"
   * </pre>
   *
   * @return map of IP address → custom device type for IPs matched by a rule carrying a {@code
   *     device_type}; empty if there are none
   */
  @Override
  public Map<String, List<com.tracepcap.analysis.spi.ClassificationHint>> applySignatures(
      UUID fileId, List<PcapParserService.ConversationInfo> conversations) {
    // Global rules, plus the capture's own if it has any (a capture analysed again keeps them).
    List<DetectionRuleEntity> rules =
        new ArrayList<>(ruleRepository.findByScopeAndEnabledTrueOrderByNameAsc(DetectionRuleEntity.Scope.GLOBAL));
    rules.addAll(
        ruleRepository.findByScopeAndFileIdAndEnabledTrueOrderByNameAsc(DetectionRuleEntity.Scope.CAPTURE, fileId));
    if (rules.isEmpty()) return Map.of();

    // Same lock as Re-apply, so the two never write one capture's matches at once (#925).
    ruleSync.lockFile(fileId);
    Map<UUID, List<UUID>> matched = evaluate(conversations, rules);

    // Label the conversations in rule order, as before; AnalysisService persists the labels.
    Map<UUID, PcapParserService.ConversationInfo> byId = new HashMap<>();
    for (PcapParserService.ConversationInfo c : conversations) byId.put(c.getEntityId(), c);
    int matchCount = 0;
    for (DetectionRuleEntity rule : rules) {
      for (UUID convId : matched.getOrDefault(rule.getId(), List.of())) {
        PcapParserService.ConversationInfo conv = byId.get(convId);
        if (conv != null && !conv.getCustomSignatures().contains(rule.getName())) {
          conv.getCustomSignatures().add(rule.getName());
          matchCount++;
        }
      }
    }
    nameProtocols(rules, matched, byId);
    // Record what was checked, at which versions, so a later rule edit shows this capture as stale.
    ruleSync.replaceResults(fileId, rules, matched, List.of());
    if (matchCount > 0) {
      log.info("Custom signatures: {} match(es) across {} conversations", matchCount, conversations.size());
    }
    return classificationHints(rules, matched, byId);
  }

  /**
   * A rule with a protocol name names the conversations it matched (#358): nDPI's name is kept
   * beside it. Where two rules name one conversation, the first by rule name wins, the same order
   * the rebuild after a rule change uses.
   */
  static void nameProtocols(
      List<DetectionRuleEntity> rules,
      Map<UUID, List<UUID>> matched,
      Map<UUID, PcapParserService.ConversationInfo> byId) {
    List<DetectionRuleEntity> naming = new ArrayList<>();
    for (DetectionRuleEntity r : rules) {
      if (r.getProtocolName() != null && !r.getProtocolName().isBlank()) naming.add(r);
    }
    naming.sort(NAMING_ORDER);
    for (DetectionRuleEntity rule : naming) {
      for (UUID convId : matched.getOrDefault(rule.getId(), List.of())) {
        PcapParserService.ConversationInfo conv = byId.get(convId);
        if (conv == null || conv.getAppNamedBy() != null) continue;
        // Recorded, not applied: the rest of analysis (hostnames, device classification, session
        // reconstruction) reads nDPI's name; the rule's is written when the row is saved.
        conv.setRuleAppName(rule.getProtocolName());
        conv.setAppNamedBy(rule.getName());
      }
    }
  }

  /**
   * Which naming rule wins a conversation (#358): by name in code-point order, then scope, then
   * id, the same order {@code RuleSync.protocolNamesForFile} uses in SQL ({@code COLLATE "C"}).
   */
  static final java.util.Comparator<DetectionRuleEntity> NAMING_ORDER =
      java.util.Comparator.comparing(DetectionRuleEntity::getName)
          .thenComparing(r -> r.getScope() == null ? "" : r.getScope().name())
          .thenComparing(r -> String.valueOf(r.getId()));


  /**
   * Which conversations each rule matches (#925): rule id → conversation ids. The matching itself
   * is the same as it has always been; see the class comment for the fields. Shared by analysis
   * and Re-apply. A payload rule reads the conversation's packets, so callers must not pass one
   * for a capture whose packets were pruned.
   */
  public Map<UUID, List<UUID>> evaluate(
      List<PcapParserService.ConversationInfo> conversations, List<DetectionRuleEntity> rules) {
    Map<UUID, List<UUID>> result = new HashMap<>();
    if (rules.isEmpty() || conversations.isEmpty()) return result;
    List<Map<String, Object>> shaped = toMaps(rules);
    for (PcapParserService.ConversationInfo conv : conversations) {
      // Fetched at most once per conversation, only if some rule actually needs it — most
      // deployments have no payload_contains/payload_regex rules at all, and this is a database
      // round trip now that payloads live there instead of on ConversationInfo (#779).
      List<String> payloads = null;
      for (int i = 0; i < shaped.size(); i++) {
        Map<String, Object> rule = shaped.get(i);

        @SuppressWarnings("unchecked")
        Map<String, Object> match = (Map<String, Object>) rule.get("match");

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> payloadContains =
            (List<Map<String, Object>>) rule.get("payload_contains");

        Object payloadRegexObj = rule.get("payload_regex");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> payloadRegex =
            payloadRegexObj instanceof List ? (List<Map<String, Object>>) payloadRegexObj : null;

        // A rule must specify at least one criterion
        boolean hasMatch = match != null && !match.isEmpty();
        boolean hasPayload = payloadContains != null && !payloadContains.isEmpty();
        boolean hasRegex = payloadRegex != null && !payloadRegex.isEmpty();
        if (!hasMatch && !hasPayload && !hasRegex) continue;

        // All specified criteria must pass (AND between match block, payload_contains, payload_regex)
        if (hasMatch && !matches(conv, match)) continue;

        boolean matchAll = Boolean.TRUE.equals(rule.get("match_all"));

        if (hasPayload || hasRegex) {
          if (payloads == null) payloads = packetLookup.payloadsInConversation(conv.getEntityId());
        }

        if (hasPayload) {
          if (!payloadContainsMatch(payloads, payloadContains, matchAll)) continue;
        }

        if (hasRegex) {
          if (!payloadRegexMatch(payloads, payloadRegex, matchAll)) continue;
        }

        result.computeIfAbsent(rules.get(i).getId(), k -> new java.util.ArrayList<>()).add(conv.getEntityId());
      }
    }
    return result;
  }

  /** Whether a rule looks inside packets, and so can't be checked once they're pruned. */
  public static boolean isPayloadRule(DetectionRuleEntity r) {
    return (r.getPayloadContains() != null && !r.getPayloadContains().isEmpty())
        || (r.getPayloadRegex() != null && !r.getPayloadRegex().isEmpty());
  }

  /**
   * The classification hints of the matched rules that carry one (#926), by IP. Which endpoint
   * gets the vote follows from the rule: the one that matched its {@code ip} or {@code cidr}; else
   * the one on its {@code dstPort} (or {@code srcPort}); else, with nothing endpoint-specific to go
   * on, both. (The old override labelled both ends, so a client talking to a camera became a
   * camera too.) One vote per rule per host.
   */
  Map<String, List<com.tracepcap.analysis.spi.ClassificationHint>> classificationHints(
      List<DetectionRuleEntity> rules,
      Map<UUID, List<UUID>> matched,
      Map<UUID, PcapParserService.ConversationInfo> byId) {
    Map<String, List<com.tracepcap.analysis.spi.ClassificationHint>> out = new HashMap<>();
    for (DetectionRuleEntity rule : rules) {
      if (rule.getDeviceType() == null || rule.getDeviceType().isBlank()) continue;
      int weight = rule.getDeviceTypeWeight() != null ? rule.getDeviceTypeWeight() : DEFAULT_HINT_WEIGHT;
      var hint = new com.tracepcap.analysis.spi.ClassificationHint(rule.getName(), rule.getDeviceType(), weight);
      java.util.Set<String> voted = new java.util.HashSet<>();
      for (UUID convId : matched.getOrDefault(rule.getId(), List.of())) {
        PcapParserService.ConversationInfo conv = byId.get(convId);
        if (conv == null) continue;
        for (String ip : hintTargets(rule.getMatchCriteria(), conv)) {
          if (ip != null && voted.add(ip)) out.computeIfAbsent(ip, k -> new ArrayList<>()).add(hint);
        }
      }
    }
    return out;
  }

  /** The weight of a classification hint that doesn't say. */
  public static final int DEFAULT_HINT_WEIGHT = 40;

  private List<String> hintTargets(Map<String, Object> match, PcapParserService.ConversationInfo conv) {
    if (match == null) match = Map.of();
    List<String> both = new ArrayList<>(List.of(conv.getSrcIp(), conv.getDstIp()));
    both.removeIf(java.util.Objects::isNull);
    if (match.containsKey("ip")) {
      String ip = String.valueOf(match.get("ip"));
      return both.stream().filter(ip::equals).toList();
    }
    if (match.containsKey("cidr")) {
      String cidr = String.valueOf(match.get("cidr"));
      return both.stream().filter(x -> CidrBlock.contains(cidr, x)).toList();
    }
    if (match.containsKey("dstPort") && conv.getDstIp() != null) return List.of(conv.getDstIp());
    if (match.containsKey("srcPort") && conv.getSrcIp() != null) return List.of(conv.getSrcIp());
    return both;
  }

  // -------------------------------------------------------------------------
  // Internal helpers
  // -------------------------------------------------------------------------

  /** Rules in the YAML-shaped map form the matcher reads. */
  private static List<Map<String, Object>> toMaps(List<DetectionRuleEntity> rules) {
    List<Map<String, Object>> out = new ArrayList<>(rules.size());
    for (DetectionRuleEntity e : rules) {
      Map<String, Object> rule = new HashMap<>();
      rule.put("name", e.getName());
      rule.put("match", e.getMatchCriteria());
      rule.put("payload_contains", e.getPayloadContains());
      rule.put("payload_regex", e.getPayloadRegex());
      rule.put("match_all", e.isMatchAll());
      if (e.getDeviceType() != null) rule.put("device_type", e.getDeviceType());
      out.add(rule);
    }
    return out;
  }

  /** Returns true if the conversation satisfies ALL non-null criteria in the match block. */
  private boolean matches(PcapParserService.ConversationInfo conv, Map<String, Object> match) {
    // ip — exact match against srcIp OR dstIp
    if (match.containsKey("ip")) {
      String ip = String.valueOf(match.get("ip"));
      if (!ip.equals(conv.getSrcIp()) && !ip.equals(conv.getDstIp())) return false;
    }

    // cidr — CIDR range match against srcIp OR dstIp
    if (match.containsKey("cidr")) {
      String cidr = String.valueOf(match.get("cidr"));
      if (!CidrBlock.contains(cidr, conv.getSrcIp()) && !CidrBlock.contains(cidr, conv.getDstIp())) return false;
    }

    // srcPort — exact match
    if (match.containsKey("srcPort")) {
      int port = toInt(match.get("srcPort"));
      if (!Integer.valueOf(port).equals(conv.getSrcPort())) return false;
    }

    // dstPort — exact match
    if (match.containsKey("dstPort")) {
      int port = toInt(match.get("dstPort"));
      if (!Integer.valueOf(port).equals(conv.getDstPort())) return false;
    }

    // ja3 — exact match against ja3Client OR ja3Server
    if (match.containsKey("ja3")) {
      String ja3 = String.valueOf(match.get("ja3"));
      boolean clientMatch = ja3.equals(conv.getJa3Client());
      boolean serverMatch = ja3.equals(conv.getJa3Server());
      if (!clientMatch && !serverMatch) return false;
    }

    // hostname — exact or wildcard match against SNI hostname
    if (match.containsKey("hostname")) {
      String pattern = String.valueOf(match.get("hostname"));
      if (!hostnameMatches(conv.getHostname(), pattern)) return false;
    }

    // app — case-insensitive match against nDPI appName. "Unknown" matches what nDPI couldn't
    // identify, which it stores as no app at all (#358).
    if (match.containsKey("app")) {
      String app = String.valueOf(match.get("app")).trim();
      String have = conv.getAppName() == null || conv.getAppName().isBlank() ? "Unknown" : conv.getAppName();
      if (!app.equalsIgnoreCase(have)) return false;
    }

    // protocol — case-insensitive match against the transport (TCP, UDP, ICMP). A TLS connection
    // is TCP even though its row is labelled "TLSV1.2"; the label is accepted too, so a rule
    // written against it keeps working.
    if (match.containsKey("protocol")) {
      String protocol = String.valueOf(match.get("protocol"));
      boolean transport = conv.getTransport() != null && protocol.equalsIgnoreCase(conv.getTransport());
      boolean label = conv.getProtocol() != null && protocol.equalsIgnoreCase(conv.getProtocol());
      if (!transport && !label) return false;
    }

    return true;
  }

  /**
   * Matches a hostname against a pattern. Supports a leading wildcard: {@code *.example.com}
   * matches any subdomain at any depth (e.g. {@code foo.example.com}, {@code foo.bar.example.com})
   * as well as the apex domain itself ({@code example.com}).
   */
  private boolean hostnameMatches(String hostname, String pattern) {
    if (hostname == null || pattern == null) return false;
    if (!pattern.startsWith("*.")) {
      return pattern.equalsIgnoreCase(hostname);
    }
    // Wildcard: strip the "*." and check that hostname ends with the remainder,
    // preceded by a "." or equal to it (covers the apex domain itself).
    // Matches any depth: "*.example.com" matches "a.example.com", "a.b.example.com", etc.
    String suffix = pattern.substring(2).toLowerCase();
    String h = hostname.toLowerCase();
    return h.equals(suffix) || h.endsWith("." + suffix);
  }

  private int toInt(Object value) {
    if (value instanceof Number) return ((Number) value).intValue();
    return Integer.parseInt(value.toString());
  }

  /**
   * Returns true if at least one (OR) or all (AND when {@code matchAll=true}) of the given payload
   * patterns are found in the raw payload bytes of any packet in the conversation.
   *
   * <p>Each pattern entry is a map with one key: {@code ascii} (plain text) or {@code hex} (hex
   * string, with optional {@code 0x} prefix and space/colon separators). Patterns are matched
   * against the packet's lowercase hex payload string.
   */
  private boolean payloadContainsMatch(
      List<String> payloads, List<Map<String, Object>> patterns, boolean matchAll) {
    for (Map<String, Object> pattern : patterns) {
      String hexNeedle = null;
      if (pattern.containsKey("ascii")) {
        hexNeedle = asciiToHex(String.valueOf(pattern.get("ascii")));
      } else if (pattern.containsKey("hex")) {
        hexNeedle = normalizeHex(String.valueOf(pattern.get("hex")));
      }
      if (hexNeedle == null || hexNeedle.isEmpty()) {
        if (matchAll) return false; // empty/invalid pattern counts as unmatched in AND mode
        continue;
      }

      final String needle = hexNeedle;
      boolean found =
          payloads.stream().anyMatch(payload -> payload != null && payload.contains(needle));

      if (matchAll && !found) return false;
      if (!matchAll && found) return true;
    }
    // matchAll: all patterns passed. OR: none matched.
    return matchAll;
  }

  /** Converts an ASCII string to its lowercase hex representation (e.g. "GET" → "474554"). */
  private String asciiToHex(String ascii) {
    if (ascii == null) return "";
    StringBuilder sb = new StringBuilder(ascii.length() * 2);
    for (char c : ascii.toCharArray()) {
      sb.append(String.format("%02x", (int) c));
    }
    return sb.toString();
  }

  /**
   * Strips hex formatting ({@code 0x} prefix, spaces, colons, hyphens) and lowercases the result.
   */
  private String normalizeHex(String hex) {
    if (hex == null) return "";
    String s = hex.toLowerCase();
    if (s.startsWith("0x")) s = s.substring(2);
    return s.replaceAll("[\\s:\\-]", "");
  }

  /**
   * Returns true if at least one (OR) or all (AND when {@code matchAll=true}) of the given regex
   * patterns match any packet payload in the conversation.
   *
   * <p>Each entry is a map with a required {@code pattern} key (standard Java regex) and an
   * optional {@code case_insensitive: true} flag. Payloads are decoded from hex to ASCII/UTF-8 and
   * capped at {@value #MAX_REGEX_PAYLOAD_BYTES} bytes per packet.
   *
   * <p>The cap bounds how much input any one match sees; it is <em>not</em> a guard against
   * catastrophic backtracking, which is exponential in the pattern rather than linear in the
   * input — a pathological pattern would blow up on far less than 64 KB. The distinction matters
   * because these patterns are operator-supplied. In practice the classic catastrophic forms
   * ({@code ^(a+)+$}, {@code (a|aa)+$}, {@code (.*a){20}}) were measured completing in
   * milliseconds against this JDK's engine, so no timeout mechanism is imposed here; if that
   * ceases to hold, the fix is an interruptible {@code CharSequence}, not a smaller cap.
   */
  private boolean payloadRegexMatch(
      List<String> payloads, List<Map<String, Object>> patterns, boolean matchAll) {
    // Lazily decoded payloads — populated on first access for each packet index
    String[] decoded = new String[payloads.size()];
    for (Map<String, Object> entry : patterns) {
      Object patternObj = entry.get("pattern");
      if (patternObj == null) {
        if (matchAll) return false;
        continue;
      }
      String patternStr = patternObj.toString();
      if (patternStr.isBlank()) {
        if (matchAll) return false;
        continue;
      }

      final int flags = Boolean.TRUE.equals(entry.get("case_insensitive"))
          ? Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE
          : 0;

      final String cacheKey = patternStr + "::" + flags;
      Pattern compiled = patternCache.computeIfAbsent(cacheKey, k -> {
        try {
          return Pattern.compile(patternStr, flags);
        } catch (PatternSyntaxException e) {
          log.warn("Invalid regex pattern '{}': {}", patternStr, e.getMessage());
          return null;
        }
      });

      if (compiled == null) {
        if (matchAll) return false;
        continue;
      }

      boolean found = false;
      for (int i = 0; i < payloads.size(); i++) {
        String payloadHex = payloads.get(i);
        if (payloadHex == null || payloadHex.isEmpty()) continue;
        if (decoded[i] == null) decoded[i] = hexToAscii(payloadHex);
        if (compiled.matcher(decoded[i]).find()) {
          found = true;
          break;
        }
      }

      if (matchAll && !found) return false;
      if (!matchAll && found) return true;
    }
    return matchAll;
  }

  /** Decodes a hex-encoded payload to a UTF-8 string, capped at {@value #MAX_REGEX_PAYLOAD_BYTES} bytes. */
  private String hexToAscii(String hex) {
    if (hex == null) return "";
    int hexLen = Math.min(hex.length() & ~1, MAX_REGEX_PAYLOAD_BYTES * 2);
    byte[] bytes = new byte[hexLen / 2];
    int out = 0;
    for (int i = 0; i < hexLen; i += 2) {
      int h1 = Character.digit(hex.charAt(i), 16);
      int h2 = Character.digit(hex.charAt(i + 1), 16);
      bytes[out++] = (h1 == -1 || h2 == -1) ? (byte) '?' : (byte) ((h1 << 4) | h2);
    }
    return new String(bytes, 0, out, StandardCharsets.UTF_8);
  }
}
