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
      String server, Integer port, String serverName, List<TlsHygiene.TlsProblem> problems, List<String> labels,
      int conversations, Instant firstSeen) {}

  /**
   * @param tlsConversations every TLS conversation in the capture, problem or not
   */
  public record TlsFindingsResponse(int tlsConversations, List<ServerProblems> servers) {}

  private final ConversationLookup conversations;
  private final com.tracepcap.analysis.spi.AnalysisSummaryLookup captures;

  public TlsFindingsResponse forFile(UUID fileId) {
    if (captures.summaryFor(fileId).isEmpty()) {
      throw new com.tracepcap.common.exception.ResourceNotFoundException("File not found: " + fileId);
    }
    List<ConversationFacts> tls = conversations.tlsSessions(fileId);
    Map<String, Acc> byServer = new LinkedHashMap<>();
    for (ConversationFacts c : tls) {
      List<TlsHygiene.TlsProblem> problems = TlsHygiene.problems(c);
      if (problems.isEmpty()) continue;
      boolean serverIsSource = serverIsSource(c);
      String server = serverIsSource ? c.flow().srcIp() : c.flow().dstIp();
      Integer port = serverIsSource ? c.flow().srcPort() : c.flow().dstPort();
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
      List<TlsHygiene.TlsProblem> ps = List.copyOf(a.problems.values());
      servers.add(new ServerProblems(a.server, a.port, a.name, ps,
          ps.stream().map(p -> TlsHygiene.label(p.kind())).toList(), a.conversations, a.first));
    }
    // Most serious first: by the worst problem, then by how much traffic.
    servers.sort(java.util.Comparator.<ServerProblems, Integer>comparing(s -> s.problems().get(0).kind().ordinal())
        .thenComparing(s -> -s.conversations()));
    return new TlsFindingsResponse(tls.size(), servers);
  }

  /**
   * Whether the server is the source side: the one that didn't open the conversation. Decided by
   * the initiator's address and port, so a loopback conversation (both sides one address) still
   * finds the server's port.
   */
  static boolean serverIsSource(ConversationFacts c) {
    var f = c.flow();
    if (f.initiatorIp() == null) return false;
    boolean initiatorIsDst = f.initiatorIp().equals(f.dstIp())
        && (f.initiatorPort() == null || f.initiatorPort().equals(f.dstPort()));
    boolean initiatorIsSrc = f.initiatorIp().equals(f.srcIp())
        && (f.initiatorPort() == null || f.initiatorPort().equals(f.srcPort()));
    return initiatorIsDst && !initiatorIsSrc;
  }

  /** The server's address. */
  static String serverOf(ConversationFacts c) {
    return serverIsSource(c) ? c.flow().srcIp() : c.flow().dstIp();
  }

  private static final class Acc {
    final String server;
    final Integer port;
    final String name;
    final Map<TlsHygiene.Kind, TlsHygiene.TlsProblem> problems = new EnumMap<>(TlsHygiene.Kind.class);
    int conversations;
    Instant first;

    Acc(String server, Integer port, String name) {
      this.server = server;
      this.port = port;
      this.name = name;
    }
  }
}
