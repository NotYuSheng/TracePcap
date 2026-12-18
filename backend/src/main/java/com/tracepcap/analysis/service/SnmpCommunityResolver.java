package com.tracepcap.analysis.service;

import com.tracepcap.common.net.IpLocality;
import com.tracepcap.common.net.TsharkFields;
import java.io.BufferedReader;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import lombok.extern.slf4j.Slf4j;

/**
 * SNMP v1/v2c community strings, as credentials (#1462). A community is the password of SNMP's
 * first two versions, and it travels in the clear: whoever reads the capture can query, and with a
 * write community reconfigure, the device. So it's stored like any captured password: masked, and
 * revealed only with permission, audited.
 *
 * <p>A manager's request to an agent (Get, GetNext, GetBulk, Set) with a community is answered by a
 * GetResponse carrying the same community when the agent accepted it; an agent ignores a wrong one,
 * so no answer is UNKNOWN, not refused. An agent's trap carries the community its manager accepts.
 * SNMPv3 is encrypted and has no community. One read-only tshark pass; never throws.
 */
@Slf4j
final class SnmpCommunityResolver {

  static final String[] FIELDS = {
    "frame.number", "frame.time_epoch", "ip.src", "udp.srcport", "ip.dst", "udp.dstport",
    "snmp.version", "snmp.community", "snmp.data", "snmp.error_status"
  };

  static final String SEPARATOR = "\u001f";

  /** At most this many distinct communities per capture, and requests awaiting an answer. */
  static final int MAX_CREDENTIALS = 2_000;
  static final int MAX_PENDING = 50_000;

  /** A request awaiting its answer: who asked whom, with what. */
  private record Asked(String manager, int managerPort, String agent, int agentPort, String version,
      String community, long frame, Instant at) {}

  /** The communities seen; null when the pass failed. */
  List<CredentialResolverService.Credential> resolve(File pcap) {
    State state = new State();
    File out = null;
    try {
      out = File.createTempFile("tshark-snmp-", ".tsv");
      List<String> cmd = TsharkFields.command(FIELDS, "tshark", "-r", pcap.getAbsolutePath(), "-Y",
          "snmp.community", "-T", "fields", "-E", "separator=" + SEPARATOR, "-E", "occurrence=f");
      Process p = new ProcessBuilder(cmd).redirectOutput(out).redirectError(ProcessBuilder.Redirect.DISCARD).start();
      if (!p.waitFor(5, TimeUnit.MINUTES)) {
        p.destroyForcibly();
        log.warn("SNMP community pass timed out");
        return null;
      }
      int rows = 0;
      try (BufferedReader br = java.nio.file.Files.newBufferedReader(out.toPath(), StandardCharsets.UTF_8)) {
        String line;
        while ((line = br.readLine()) != null) {
          rows++;
          try {
            state.accept(TsharkFields.fold(line.split(SEPARATOR, -1), FIELDS));
          } catch (RuntimeException e) {
            log.debug("Skipped an SNMP packet: {}", e.getMessage());
          }
        }
      }
      if (p.exitValue() != 0 && rows == 0) {
        log.warn("SNMP community pass failed: tshark exited {}", p.exitValue());
        return null;
      }
    } catch (Exception e) {
      log.warn("SNMP community pass failed: {}", e.getMessage());
      return null;
    } finally {
      if (out != null && !out.delete()) out.deleteOnExit();
    }
    return state.finish();
  }

  /** The pass's state: requests awaiting their answer, and the communities found. */
  static final class State {
    final Map<String, Asked> pending = new LinkedHashMap<>();
    final Map<String, CredentialResolverService.Credential> found = new LinkedHashMap<>();

    void accept(String[] f) {
      if (f.length < FIELDS.length) return;
      String community = f[7];
      if (community.isEmpty()) return;
      long frame = parseLong(f[0]);
      Instant at = instant(f[1]);
      String src = f[2], dst = f[4];
      int sport = parseInt(f[3]), dport = parseInt(f[5]);
      // snmp.version is the protocol's version number (0 = v1, 1 = v2c, 3 = v3), not a boolean.
      String version = f[6].isBlank() ? null : switch (parseInt(f[6])) {
        case 0 -> "v1";
        case 1 -> "v2c";
        default -> null;
      };
      if (version == null) return; // SNMPv3 has no community
      String pdu = f[8];
      switch (pdu) {
        case "0", "1", "3", "5" -> { // Get, GetNext, Set, GetBulk: a manager asks an agent
          if (!IpLocality.isHostAddress(dst) || pending.size() >= MAX_PENDING) return;
          Asked a = new Asked(src, sport, dst, dport, version, community, frame, at);
          pending.putIfAbsent(answerKey(dst, dport, src, sport, community), a);
          // Recorded now as unanswered; an answer upgrades it.
          record(a.manager(), a.managerPort(), a.agent(), a.agentPort(), version + ("3".equals(pdu) ? " Set" : ""),
              community, CredentialResolverService.UNKNOWN, frame, at, true);
        }
        case "2" -> { // GetResponse: the agent answers its manager
          Asked a = pending.remove(answerKey(src, sport, dst, dport, community));
          if (a == null) return;
          // errorStatus 0 is noError; any error still means the community was accepted by v2c agents,
          // but v1 agents answer a bad community with nothing, so an answer is acceptance.
          record(a.manager(), a.managerPort(), a.agent(), a.agentPort(), a.version(), community,
              CredentialResolverService.ACCEPTED, a.frame(), a.at(), false);
        }
        case "4", "7" -> // Trap, SNMPv2-Trap: the agent sends its manager the community it accepts
            record(src, sport, dst, dport, version + " trap", community, CredentialResolverService.UNKNOWN, frame, at, true);
        default -> {
          // Inform and the rest: nothing to learn about the community's acceptance.
        }
      }
    }

    private static String answerKey(String agent, int agentPort, String manager, int managerPort, String community) {
      return agent + "|" + agentPort + "|" + manager + "|" + managerPort + "|" + community;
    }

    /**
     * One community per manager, agent and kind (request or trap). {@code sent} counts a request or
     * trap; an answer only marks it accepted.
     */
    private void record(String client, int clientPort, String server, int serverPort, String mechanism,
        String community, String outcome, long frame, Instant at, boolean sent) {
      String kind = mechanism.endsWith(" trap") ? "trap" : "request";
      String key = client + "|" + server + "|" + serverPort + "|" + kind + "|" + community;
      CredentialResolverService.Credential was = found.get(key);
      if (was == null) {
        if (found.size() >= MAX_CREDENTIALS) return;
        found.put(key, new CredentialResolverService.Credential("SNMP", mechanism, client, clientPort, server, serverPort,
            null, "(community)", community, outcome, false, frame, at, sent ? 1 : 0));
        return;
      }
      String better = CredentialResolverService.ACCEPTED.equals(outcome) ? outcome : was.outcome();
      // A Set (a write) is the finding: once any request was one, the mechanism says so.
      String mech = mechanism.endsWith(" Set") ? mechanism : was.mechanism();
      found.put(key, new CredentialResolverService.Credential(was.protocol(), mech, was.clientIp(), was.clientPort(),
          was.serverIp(), was.serverPort(), null, was.username(), was.secret(), better, false, was.firstFrame(),
          was.firstSeen(), was.count() + (sent ? 1 : 0)));
    }

    List<CredentialResolverService.Credential> finish() {
      return new ArrayList<>(found.values());
    }
  }

  private static long parseLong(String s) {
    try {
      return Long.parseLong(s.trim());
    } catch (RuntimeException e) {
      return 0;
    }
  }

  private static int parseInt(String s) {
    try {
      return Integer.parseInt(s.trim());
    } catch (RuntimeException e) {
      return 0;
    }
  }

  private static Instant instant(String epoch) {
    if (epoch == null || epoch.isBlank()) return null;
    try {
      double s = Double.parseDouble(epoch.trim());
      long secs = (long) Math.floor(s);
      return Instant.ofEpochSecond(secs, Math.round((s - secs) * 1_000_000_000L));
    } catch (NumberFormatException e) {
      return null;
    }
  }
}
