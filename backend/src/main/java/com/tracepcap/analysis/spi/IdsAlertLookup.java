package com.tracepcap.analysis.spi;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Every Suricata alert as it was logged (#1265), for other modules: the conversation detail and the
 * knowledge layer. {@link ConversationLookup}'s {@code suricataAlerts} stays the deduplicated
 * message list; this is the record behind it.
 */
public interface IdsAlertLookup {

  /**
   * One alert.
   *
   * @param srcIp the side that sent the packet that fired it: for a "response" rule, the server
   * @param signatureSeverity the rule's own metadata ("Critical", "Major", "Minor", "Informational")
   * @param confidence the rule's own metadata ("High", "Medium", "Low")
   * @param metadata the rule's whole metadata block, key → values
   * @param httpUrl the request the alert fired on, when it was HTTP
   */
  record IdsAlertFacts(
      UUID conversationId,
      LocalDateTime time,
      String srcIp,
      Integer srcPort,
      String dstIp,
      Integer dstPort,
      long sid,
      Integer rev,
      String signature,
      String category,
      Integer severity,
      String signatureSeverity,
      String confidence,
      String attackTarget,
      Map<String, List<String>> metadata,
      String httpMethod,
      String httpHost,
      String httpUrl,
      String httpUserAgent,
      Integer httpStatus) {}

  /** One Suricata protocol anomaly (#1268): traffic a parser found malformed or one-sided. */
  record AnomalyFacts(
      LocalDateTime time, String srcIp, String dstIp, String type, String layer, String appProto,
      String event) {}

  /**
   * How many alerts fired on a conversation and how many of them have records (#1284). The records
   * stop at 100 each way on a connection and 20,000 per capture, so {@code kept} can be less than
   * {@code total}; the records kept are the first.
   */
  record AlertCount(UUID conversationId, String srcIp, String dstIp, int total, int kept) {
    public boolean truncated() {
      return kept < total;
    }
  }

  /** A capture's alert counts, one per conversation that had any; empty for older captures. */
  default List<AlertCount> countsForFile(UUID fileId) {
    return List.of();
  }

  /** A conversation's alert count; empty when it had none or was analysed before #1284. */
  default java.util.Optional<AlertCount> countFor(UUID conversationId) {
    return java.util.Optional.empty();
  }

  /** A conversation's protocol anomalies, oldest first. */
  List<AnomalyFacts> anomaliesFor(UUID conversationId);

  /** A conversation's alerts, oldest first. */
  List<IdsAlertFacts> forConversation(UUID conversationId);

  /** A capture's alerts, oldest first. */
  List<IdsAlertFacts> forFile(UUID fileId);

  /** A stored alert label's shape: {@code "<signature> (sid:<id> sev:<n>)"} (SuricataService). */
  java.util.regex.Pattern LABEL_SID = java.util.regex.Pattern.compile("\\(sid:(\\d+)");

  /** The sid in a conversation's stored alert label; null when it has none. */
  static Long sidOf(String label) {
    if (label == null) return null;
    java.util.regex.Matcher m = LABEL_SID.matcher(label);
    return m.find() ? Long.parseLong(m.group(1)) : null;
  }

  java.util.regex.Pattern LABEL_LEVEL = java.util.regex.Pattern.compile("sev:\\s*(\\d+)");
  java.util.regex.Pattern LABEL_TAIL = java.util.regex.Pattern.compile("\\s*\\(sid:[^)]*\\)\\s*$");

  /**
   * Suricata's severity in a stored alert label, 1 (high) to 3 (informational, e.g. "ET POLICY
   * curl User-Agent"); 0 when the label doesn't say (#452).
   */
  static int levelOf(String label) {
    if (label == null) return 0;
    java.util.regex.Matcher m = LABEL_LEVEL.matcher(label);
    return m.find() ? Integer.parseInt(m.group(1)) : 0;
  }

  /**
   * Whether a stored alert counts as a risk: severity 1 or 2, or unknown (an unknown isn't
   * dropped). One rule for the map's risk flag, the traffic groups and the knowledge board (#452).
   */
  static boolean isRisk(String label) {
    int level = levelOf(label);
    return level == 0 || level <= 2;
  }

  /** The signature alone, without its sid and severity: "ET MALWARE STRRAT CnC Checkin". */
  static String signatureOf(String label) {
    return label == null ? null : LABEL_TAIL.matcher(label).replaceFirst("").trim();
  }

  /** How many alerts one rule fired in a capture, with the class they logged. */
  record SignatureCount(long sid, String signature, String category, long count) {}

  /** One alerted flow's endpoints. */
  record AlertEndpoints(String srcIp, Integer srcPort, String dstIp, Integer dstPort) {}

  /** One rule's alerts between one pair of hosts, and when they fired (#1478). */
  record PairCount(
      long sid, String signature, String category, String srcIp, String dstIp,
      LocalDateTime first, LocalDateTime last, long count) {}

  /**
   * A capture's alerts counted per rule and host pair: each rule's busiest {@code perRule} pairs,
   * so a noisy rule can't crowd out a quiet one, then the busiest {@code total} of those.
   */
  default List<PairCount> countsByPair(UUID fileId, int perRule, int total) {
    Map<List<Object>, PairCount> acc = new java.util.LinkedHashMap<>();
    for (IdsAlertFacts a : forFile(fileId)) {
      List<Object> k = java.util.Arrays.asList(a.sid(), a.signature(), a.category(), a.srcIp(), a.dstIp());
      PairCount p = acc.get(k);
      LocalDateTime t = a.time();
      acc.put(k, p == null
          ? new PairCount(a.sid(), a.signature(), a.category(), a.srcIp(), a.dstIp(), t, t, 1)
          : new PairCount(p.sid(), p.signature(), p.category(), p.srcIp(), p.dstIp(),
              t != null && (p.first() == null || t.isBefore(p.first())) ? t : p.first(),
              t != null && (p.last() == null || t.isAfter(p.last())) ? t : p.last(), p.count() + 1));
    }
    Map<Long, List<PairCount>> byRule = new java.util.LinkedHashMap<>();
    acc.values().forEach(p -> byRule.computeIfAbsent(p.sid(), k -> new java.util.ArrayList<>()).add(p));
    return byRule.values().stream()
        .flatMap(l -> l.stream().sorted(java.util.Comparator.comparingLong(PairCount::count).reversed()).limit(perRule))
        .sorted(java.util.Comparator.comparingLong(PairCount::count).reversed()).limit(total).toList();
  }

  /** A capture's alerts counted per rule (#1477), without loading every record. */
  default List<SignatureCount> countsBySignature(UUID fileId) {
    java.util.Map<List<Object>, long[]> acc = new java.util.LinkedHashMap<>();
    for (IdsAlertFacts a : forFile(fileId)) {
      acc.computeIfAbsent(java.util.Arrays.asList(a.sid(), a.signature(), a.category()), k -> new long[1])[0]++;
    }
    List<SignatureCount> out = new java.util.ArrayList<>();
    acc.forEach((k, n) -> out.add(new SignatureCount((Long) k.get(0), (String) k.get(1), (String) k.get(2), n[0])));
    return out;
  }

  /** The distinct endpoints of a capture's alerts that involve any of {@code ips}. */
  default List<AlertEndpoints> endpointsInvolving(UUID fileId, java.util.Collection<String> ips) {
    if (ips.isEmpty()) return List.of();
    return forFile(fileId).stream()
        .filter(a -> ips.contains(a.srcIp()) || ips.contains(a.dstIp()))
        .map(a -> new AlertEndpoints(a.srcIp(), a.srcPort(), a.dstIp(), a.dstPort()))
        .distinct().toList();
  }
}
