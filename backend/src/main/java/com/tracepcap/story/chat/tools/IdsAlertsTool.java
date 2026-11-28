package com.tracepcap.story.chat.tools;

import com.fasterxml.jackson.databind.JsonNode;
import com.tracepcap.analysis.spi.IdsAlertLookup;
import com.tracepcap.analysis.spi.IdsAlertLookup.IdsAlertFacts;
import com.tracepcap.story.chat.ChatTool;
import com.tracepcap.story.service.LlmToolSpec;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

/**
 * Suricata's alerts on the capture (#624), grouped by signature: which rule fired, how often,
 * between whom, and a sample request. Read-only, from the alerts the analysis kept.
 */
@Component
@RequiredArgsConstructor
class IdsAlertsTool implements ChatTool {

  private final IdsAlertLookup alerts;

  public String name() { return "ids_alerts"; }
  public String label() { return "IDS alerts"; }
  public String summary() { return "Suricata's alerts, by signature"; }
  public String example() { return "Which IDS rules fired on 10.0.0.5?"; }

  public LlmToolSpec spec() {
    return new LlmToolSpec(name(),
        "Suricata IDS alerts on this capture, grouped by signature: the rule, its category and"
            + " severity (1 is the most severe), how many times it fired, the hosts on each side,"
            + " the first and last time, and one sample (the HTTP request when there was one)."
            + " An alert is a rule matching, not proof of an attack. Records stop at 100 each way"
            + " per connection, so a count marked atLeast is a lower bound. Empty when Suricata was off.",
        LlmToolSpec.schema()
            .property("ip", "string", "Only alerts with this address on either side.")
            .property("signature", "string", "Part of the signature text, e.g. 'ET MALWARE'.")
            .property("maxSeverity", "integer", "Only alerts at least this severe (1, 2 or 3).")
            .property("limit", "integer", "How many signatures to return (default 15, at most 40).")
            .build());
  }

  public Result run(ChatToolContext ctx, JsonNode args) {
    // Any spelling of the address matches the stored one (RFC 5952 for IPv6).
    com.tracepcap.common.net.IpAddress ip =
        ToolArgs.text(args, "ip") == null ? null : com.tracepcap.common.net.IpAddress.parse(ToolArgs.text(args, "ip")).orElse(null);
    if (ToolArgs.text(args, "ip") != null && ip == null) {
      throw new IllegalArgumentException("Not an IP address: " + ToolArgs.text(args, "ip"));
    }
    String sig = ToolArgs.text(args, "signature");
    Integer maxSeverity = ToolArgs.integer(args, "maxSeverity");
    int limit = ToolArgs.limit(args, 15, 40);
    // Connections whose records were cut off (#1284): counts on them are lower bounds.
    java.util.Set<java.util.UUID> truncated = new java.util.HashSet<>();
    int firedTotal = 0;
    for (var c : alerts.countsForFile(ctx.fileId())) {
      firedTotal += c.total();
      if (c.truncated()) truncated.add(c.conversationId());
    }
    Map<Long, Group> groups = new LinkedHashMap<>();
    int matched = 0;
    for (IdsAlertFacts a : alerts.forFile(ctx.fileId())) {
      if (ip != null && !sameIp(ip, a.srcIp()) && !sameIp(ip, a.dstIp())) continue;
      if (sig != null && (a.signature() == null
          || !a.signature().toLowerCase(Locale.ROOT).contains(sig.toLowerCase(Locale.ROOT)))) continue;
      if (maxSeverity != null && (a.severity() == null || a.severity() > maxSeverity)) continue;
      matched++;
      Group g = groups.computeIfAbsent(a.sid(), k -> new Group(a));
      g.add(a);
      if (truncated.contains(a.conversationId())) g.atLeast = true;
    }
    List<Group> sorted = new ArrayList<>(groups.values());
    sorted.sort(Comparator.comparing((Group g) -> g.first.severity() == null ? 9 : g.first.severity())
        .thenComparing(g -> -g.count));
    List<Map<String, Object>> rows = new ArrayList<>();
    for (Group g : sorted.subList(0, Math.min(limit, sorted.size()))) rows.add(g.row());
    boolean cut = !truncated.isEmpty();
    String summary = matched == 0
        ? "no alerts" + (ip != null || sig != null || maxSeverity != null ? " matching" : "")
        : (cut ? "at least " : "") + matched + (matched == 1 ? " alert" : " alerts") + " from " + groups.size()
            + (groups.size() == 1 ? " signature" : " signatures")
            + (sorted.isEmpty() ? "" : ", most severe " + sorted.get(0).name());
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("alerts", matched);
    data.put("signatures", groups.size());
    if (cut) {
      data.put("recordsCutOff", true);
      data.put("alertsFiredInAll", firedTotal);
    }
    data.put("bySignature", rows);
    return Result.of(summary, data);
  }

  private static boolean sameIp(com.tracepcap.common.net.IpAddress want, String stored) {
    return stored != null && com.tracepcap.common.net.IpAddress.parse(stored).map(want::equals).orElse(false);
  }

  private static final class Group {
    final IdsAlertFacts first;
    int count;
    boolean atLeast;
    final java.util.Set<String> sources = new java.util.TreeSet<>();
    final java.util.Set<String> targets = new java.util.TreeSet<>();
    java.time.LocalDateTime firstAt;
    java.time.LocalDateTime lastAt;

    Group(IdsAlertFacts first) {
      this.first = first;
    }

    void add(IdsAlertFacts a) {
      count++;
      if (a.srcIp() != null && sources.size() < 5) sources.add(a.srcIp());
      if (a.dstIp() != null && targets.size() < 5) targets.add(a.dstIp());
      if (a.time() != null) {
        if (firstAt == null || a.time().isBefore(firstAt)) firstAt = a.time();
        if (lastAt == null || a.time().isAfter(lastAt)) lastAt = a.time();
      }
    }

    String name() {
      return first.signature() != null ? first.signature() : "sid " + first.sid();
    }

    Map<String, Object> row() {
      Map<String, Object> r = new LinkedHashMap<>();
      r.put("signature", name());
      r.put("sid", first.sid());
      r.put("category", first.category());
      r.put("severity", first.severity());
      r.put("count", count);
      if (atLeast) r.put("atLeast", true);
      r.put("from", sources);
      r.put("to", targets);
      r.put("first", firstAt == null ? null : firstAt.toString());
      r.put("last", lastAt == null ? null : lastAt.toString());
      if (first.httpUrl() != null) {
        r.put("sampleRequest", (first.httpMethod() == null ? "" : first.httpMethod() + " ")
            + (first.httpHost() == null ? "" : first.httpHost()) + first.httpUrl());
      }
      return r;
    }
  }
}
