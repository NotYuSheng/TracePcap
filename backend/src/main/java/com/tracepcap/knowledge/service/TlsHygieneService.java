package com.tracepcap.knowledge.service;

import com.tracepcap.analysis.spi.ConversationLookup;
import com.tracepcap.analysis.spi.ConversationLookup.ConversationFacts;
import com.tracepcap.common.time.ServerTime;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

/** A capture's TLS problems by server (#1486), for the Overview's TLS panel. */
@Service
@RequiredArgsConstructor
public class TlsHygieneService {

  /**
   * One server with problems.
   *
   * @param serverName the name the clients asked for (SNI), null when none
   * @param problems one per kind, most serious first, with what shows it
   * @param conversations how many of its TLS conversations had a problem
   */
  public record ServerProblems(
      String server, Integer port, String serverName, List<TlsHygiene.Problem> problems, List<String> labels,
      int conversations, Instant firstSeen) {}

  /**
   * @param tlsConversations every TLS conversation in the capture, problem or not
   */
  public record Result(int tlsConversations, List<ServerProblems> servers) {}

  private final ConversationLookup conversations;

  public Result forFile(UUID fileId) {
    List<ConversationFacts> tls = conversations.tlsConversations(fileId);
    Map<String, Acc> byServer = new LinkedHashMap<>();
    for (ConversationFacts c : tls) {
      List<TlsHygiene.Problem> problems = TlsHygiene.problems(c);
      if (problems.isEmpty()) continue;
      String server = serverOf(c);
      Integer port = server != null && server.equals(c.flow().srcIp()) ? c.flow().srcPort() : c.flow().dstPort();
      String name = c.tls().hostname() == null || c.tls().hostname().isBlank() ? null : c.tls().hostname().trim();
      Acc acc = byServer.computeIfAbsent(server + "|" + port + "|" + name, k -> new Acc(server, port, name));
      acc.conversations++;
      problems.forEach(p -> acc.problems.putIfAbsent(p.kind(), p));
      if (c.flow().startTime() != null) {
        Instant t = ServerTime.toInstant(c.flow().startTime());
        if (acc.first == null || t.isBefore(acc.first)) acc.first = t;
      }
    }
    List<ServerProblems> servers = new ArrayList<>();
    for (Acc a : byServer.values()) {
      List<TlsHygiene.Problem> ps = List.copyOf(a.problems.values());
      servers.add(new ServerProblems(a.server, a.port, a.name, ps,
          ps.stream().map(p -> TlsHygiene.label(p.kind())).toList(), a.conversations, a.first));
    }
    // Most serious first: by the worst problem, then by how much traffic.
    servers.sort(java.util.Comparator.<ServerProblems, Integer>comparing(s -> s.problems().get(0).kind().ordinal())
        .thenComparing(s -> -s.conversations()));
    return new Result(tls.size(), servers);
  }

  /** The server's side: the one that didn't open the conversation, else the destination. */
  static String serverOf(ConversationFacts c) {
    var f = c.flow();
    if (f.initiatorIp() != null && f.initiatorIp().equals(f.dstIp())) return f.srcIp();
    return f.dstIp();
  }

  private static final class Acc {
    final String server;
    final Integer port;
    final String name;
    final Map<TlsHygiene.Kind, TlsHygiene.Problem> problems = new EnumMap<>(TlsHygiene.Kind.class);
    int conversations;
    Instant first;

    Acc(String server, Integer port, String name) {
      this.server = server;
      this.port = port;
      this.name = name;
    }
  }
}
