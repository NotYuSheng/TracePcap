package com.tracepcap.knowledge.service;

import com.tracepcap.analysis.spi.IdsAlertLookup;
import com.tracepcap.analysis.spi.IdsRuleMetadata;
import com.tracepcap.common.attack.AttackTag;
import com.tracepcap.common.net.LocalityPolicy;
import com.tracepcap.common.net.LocalityRules;
import com.tracepcap.common.time.ServerTime;
import com.tracepcap.knowledge.spi.Answer;
import com.tracepcap.knowledge.spi.InvestigationReport;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

/**
 * Each host's part in an attack, in time order (#1478): the ATT&amp;CK tactics it took part in, from
 * the IDS alerts it sent or received and the checks that name it. An alert belongs to its internal
 * end (the victim side), or to both ends when neither is internal; a check's answer to the hosts it
 * names. Repeats merge into one step with how often and over what span.
 */
@Service
@RequiredArgsConstructor
public class AttackFlow {

  /**
   * One step in a host's flow.
   *
   * @param first when it first happened; null when the source carries no time
   * @param peer the other side, for an alert
   * @param what the rule's signature or the check's headline
   * @param count the alerts or answers merged into it
   */
  public record Step(
      LocalDateTime first, LocalDateTime last, AttackTag tag, String what, String peer, long count) {}

  /** One host and its steps, earliest first. */
  public record HostFlow(String ip, List<Step> steps) {
    /** The distinct tactics it took part in. */
    public Set<String> tactics() {
      Set<String> out = new LinkedHashSet<>();
      steps.forEach(s -> out.add(s.tag().tacticId()));
      return out;
    }
  }

  /** Each rule's busiest host pairs read, and the most read in all: enough for any flow a person reads. */
  static final int PAIRS_PER_RULE = 50;
  static final int MAX_PAIRS = 5000;
  static final int MAX_HOSTS = 25;
  static final int MAX_STEPS = 60;

  private final IdsAlertLookup alerts;
  private final IdsRuleMetadata rules;
  private final LocalityPolicy locality;
  private final com.tracepcap.common.attack.AttackCalls calls;

  public List<HostFlow> forFile(UUID fileId, InvestigationReport report) {
    List<Answer> answers = AttackTagging.answers(report);
    Set<String> c2s = new LinkedHashSet<>();
    answers.forEach(a -> c2s.addAll(CheckTechniques.c2Addresses(a)));
    return build(answers, alerts.countsByPair(fileId, PAIRS_PER_RULE, MAX_PAIRS),
        alerts.endpointsInvolving(fileId, c2s), rules, locality.currentRules(), calls.forFile(fileId));
  }

  /** {@link #build} with no analyst calls. */
  static List<HostFlow> build(
      List<Answer> answers, List<IdsAlertLookup.PairCount> pairs,
      List<IdsAlertLookup.AlertEndpoints> c2Endpoints, IdsRuleMetadata rules, LocalityRules local) {
    return build(answers, pairs, c2Endpoints, rules, local, List.of());
  }

  /** Board-free seam: the flows over plain inputs. */
  /**
   * @param calls the analyst's calls: a dismissed tag leaves the flow too (#1481). An addition has
   *     no host or time, so it shows on the tab, not here.
   */
  static List<HostFlow> build(
      List<Answer> answers, List<IdsAlertLookup.PairCount> pairs,
      List<IdsAlertLookup.AlertEndpoints> c2Endpoints, IdsRuleMetadata rules, LocalityRules local,
      List<com.tracepcap.common.attack.AttackCalls.Call> calls) {
    Map<String, Map<List<Object>, Step>> byHost = new LinkedHashMap<>();
    Map<String, Set<Integer>> ports = AttackTagging.serverPorts(c2Endpoints);

    for (Answer a : answers) {
      LocalDateTime at = time(a.attributes().get("firstSeen"));
      List<String> c2s = CheckTechniques.c2Addresses(a);
      // A C2 answer names the server; the step belongs to the internal hosts that talked to it.
      List<String> hosts = c2s.isEmpty() ? hostsOf(a) : victimsOf(c2s, c2Endpoints, local);
      for (AttackTag tag : CheckTechniques.of(a, ip -> ports.getOrDefault(ip, Set.of()))) {
        if (com.tracepcap.common.attack.AttackCalls.dismisses(calls, tag)) continue;
        for (String host : hosts) {
          String peer = c2s.isEmpty() || c2s.contains(host) ? null : String.join(", ", c2s);
          add(byHost, host, new Step(at, at, tag, a.headline(), peer, 1));
        }
      }
    }
    for (IdsAlertLookup.PairCount p : pairs) {
      List<AttackTag> tags = rules.attackFor(p.sid(), p.category()).stream()
          .filter(t -> !com.tracepcap.common.attack.AttackCalls.dismisses(calls, t)).toList();
      if (tags.isEmpty()) continue;
      boolean srcLocal = p.srcIp() != null && local.isLocal(p.srcIp());
      boolean dstLocal = p.dstIp() != null && local.isLocal(p.dstIp());
      boolean neither = !srcLocal && !dstLocal;
      for (AttackTag tag : tags) {
        if ((srcLocal || neither) && p.srcIp() != null) {
          add(byHost, p.srcIp(), new Step(p.first(), p.last(), tag, p.signature(), p.dstIp(), p.count()));
        }
        if ((dstLocal || neither) && p.dstIp() != null) {
          add(byHost, p.dstIp(), new Step(p.first(), p.last(), tag, p.signature(), p.srcIp(), p.count()));
        }
      }
    }

    List<HostFlow> out = new ArrayList<>();
    byHost.forEach((host, steps) -> out.add(new HostFlow(host, steps.values().stream()
        .sorted(Comparator.comparing(Step::first, Comparator.nullsLast(Comparator.naturalOrder())))
        .limit(MAX_STEPS).toList())));
    out.sort(Comparator.<HostFlow>comparingInt(h -> h.tactics().size()).reversed()
        .thenComparing(Comparator.<HostFlow>comparingLong(
            h -> h.steps().stream().mapToLong(Step::count).sum()).reversed()));
    return out.stream().limit(MAX_HOSTS).toList();
  }

  /** Merges a step into the host's: the same tag, what and peer become one, spanning both. */
  private static void add(Map<String, Map<List<Object>, Step>> byHost, String host, Step s) {
    List<Object> key = java.util.Arrays.asList(s.tag(), s.what(), s.peer());
    byHost.computeIfAbsent(host, k -> new LinkedHashMap<>()).merge(key, s, (x, y) -> new Step(
        min(x.first(), y.first()), max(x.last(), y.last()), x.tag(), x.what(), x.peer(), x.count() + y.count()));
  }

  /**
   * The internal hosts that talked to these C2 servers in the alerts; the servers themselves when no
   * internal host did (a capture of two outside hosts).
   */
  static List<String> victimsOf(
      List<String> c2s, List<IdsAlertLookup.AlertEndpoints> endpoints, LocalityRules local) {
    Set<String> out = new LinkedHashSet<>();
    for (IdsAlertLookup.AlertEndpoints e : endpoints) {
      if (c2s.contains(e.srcIp()) && e.dstIp() != null && local.isLocal(e.dstIp())) out.add(e.dstIp());
      if (c2s.contains(e.dstIp()) && e.srcIp() != null && local.isLocal(e.srcIp())) out.add(e.srcIp());
    }
    return out.isEmpty() ? c2s : new ArrayList<>(out);
  }

  /** The hosts an answer is about, by the attributes checks record them under. */
  static List<String> hostsOf(Answer a) {
    Set<String> out = new LinkedHashSet<>();
    for (String k : List.of("host", "client", "server")) {
      Object v = a.attributes().get(k);
      if (v != null && !String.valueOf(v).isBlank()) out.add(String.valueOf(v));
    }
    if (out.isEmpty()) out.addAll(CheckTechniques.c2Addresses(a));
    return new ArrayList<>(out);
  }

  private static LocalDateTime time(Object v) {
    if (v instanceof LocalDateTime t) return t;
    if (v == null) return null;
    try {
      return ServerTime.parse(String.valueOf(v));
    } catch (RuntimeException e) {
      return null;
    }
  }

  private static LocalDateTime min(LocalDateTime a, LocalDateTime b) {
    if (a == null) return b;
    if (b == null) return a;
    return a.isBefore(b) ? a : b;
  }

  private static LocalDateTime max(LocalDateTime a, LocalDateTime b) {
    if (a == null) return b;
    if (b == null) return a;
    return a.isAfter(b) ? a : b;
  }
}
