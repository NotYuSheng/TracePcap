package com.tracepcap.analysis.service;

import com.tracepcap.analysis.service.TcpFingerprints.Match;
import com.tracepcap.analysis.service.TcpFingerprints.Observation;
import com.tracepcap.analysis.service.TcpFingerprints.Side;
import com.tracepcap.analysis.spi.ClassificationHint;
import com.tracepcap.common.net.TsharkFields;
import java.io.BufferedReader;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

/**
 * Each host's passive OS guess from its TCP SYNs (as a client) and SYN-ACKs (as a server) (#1487),
 * matched against the bundled signatures ({@link TcpFingerprints}). One read-only tshark pass over
 * the handshake packets only. Degrades quietly: no tshark, or a failed pass, guesses nothing.
 */
@Slf4j
@Service
public class OsFingerprintResolverService {

  /** At most this many hosts get a guess per capture (a scan capture has 200k addresses). */
  static final int MAX_HOSTS = 20_000;

  static final String[] FIELDS = {
    "ip.src", "ip.ttl", "ipv6.hlim", "ip.hdr_len", "ip.flags.df", "ip.id", "ip.dsfield.ecn",
    // tcp.flags whole (its ECE and CWR bits): the ECE flag's own field is named differently in
    // tshark 3.6 (bundled) and 4.x, and an unknown field fails the whole pass.
    "tcp.flags.ack", "tcp.flags", "tcp.flags.urg", "tcp.urgent_pointer", "tcp.ack_raw",
    "tcp.options.mss_val", "tcp.window_size_value", "tcp.options.wscale.shift", "tcp.option_kind",
    "tcp.options.timestamp.tsval", "tcp.options.timestamp.tsecr", "tcp.len", "ipv6.tclass.ecn"
  };

  /** Only a host's own handshakes: an ICMP error quoting someone's SYN would be read as the router's. */
  static final String FILTER = "tcp.flags.syn==1 && !icmp && !icmpv6";

  /**
   * One host's guess on one side.
   *
   * @param signature what its packets showed, in p0f's notation (the most common one)
   * @param matched the signature it matched
   * @param packets how many of its handshake packets matched that label
   */
  public record Guess(
      String ip, Side side, String name, String flavor, String osClass, String kind, String source,
      int confidence, boolean fuzzy, String signature, String matched, int packets) {

    public String label() {
      return flavor == null || flavor.isBlank() ? name : name + " " + flavor;
    }

    /** A tool's fingerprint (p0f's class "!": Nmap's SYN scan, say), not an operating system's. */
    public boolean tool() {
      return "!".equals(osClass);
    }
  }

  public List<Guess> resolve(File pcap) {
    Tally tally = new Tally(TcpFingerprints.bundled());
    File out = null;
    try {
      out = File.createTempFile("tshark-syn-", ".tsv");
      List<String> cmd = TsharkFields.command(FIELDS, "tshark", "-r", pcap.getAbsolutePath(),
          "-Y", FILTER, "-T", "fields", "-E", "separator=/t", "-E", "occurrence=a", "-E", "aggregator=,");
      Process p = new ProcessBuilder(cmd).redirectOutput(out).redirectError(ProcessBuilder.Redirect.DISCARD).start();
      if (!p.waitFor(2, TimeUnit.MINUTES)) {
        p.destroyForcibly();
        log.warn("OS fingerprint pass timed out");
        return List.of();
      }
      try (BufferedReader br = java.nio.file.Files.newBufferedReader(out.toPath(), StandardCharsets.UTF_8)) {
        String line;
        while ((line = br.readLine()) != null) tally.accept(TsharkFields.fold(line.split("\t", -1), FIELDS));
      }
    } catch (Exception e) {
      log.warn("OS fingerprint pass failed: {}", e.getMessage());
      return List.of();
    } finally {
      if (out != null && !out.delete()) out.deleteOnExit();
    }
    List<Guess> guesses = tally.guesses();
    log.info("OS fingerprints: {} guess(es) from {} handshake packet(s)", guesses.size(), tally.packets);
    return guesses;
  }

  /** One handshake packet as an observation; null when it can't be one (no address, no window). */
  static Observation observe(String[] f) {
    if (f.length < FIELDS.length || first(f[0]) == null) return null;
    boolean v6 = first(f[1]) == null && first(f[2]) != null;
    Integer ttl = integer(first(v6 ? f[2] : f[1]));
    Integer window = integer(first(f[13]));
    if (ttl == null || window == null) return null;
    boolean ack = TsharkFields.isTrue(first(f[7]));
    Side side = ack ? Side.RESPONSE : Side.REQUEST;
    int olen = 0;
    Integer hdr = integer(first(f[3]));
    if (!v6 && hdr != null && hdr > 20) olen = hdr - 20;
    boolean df = TsharkFields.isTrue(first(f[4]));
    Long id = hex(first(f[5]));
    Set<String> q = new LinkedHashSet<>();
    if (df) q.add("df");
    if (!v6 && id != null) {
      if (df && id != 0) q.add("id+");
      if (!df && id == 0) q.add("id-");
    }
    Integer ecn = integer(first(f[6]));
    Integer ecn6 = integer(first(f[19]));
    Long flags = hex(first(f[8]));
    // ECN: the IP header's bits, or the SYN's ECE (0x40) or CWR (0x80), as p0f takes them.
    if ((ecn != null && ecn != 0) || (ecn6 != null && ecn6 != 0) || (flags != null && (flags & 0xC0) != 0)) q.add("ecn");
    Long urgPtr = integer(first(f[10])) == null ? null : (long) integer(first(f[10]));
    if (!TsharkFields.isTrue(first(f[9])) && urgPtr != null && urgPtr != 0) q.add("uptr+");
    Long ackRaw = longValue(first(f[11]));
    if (!ack && ackRaw != null && ackRaw != 0) q.add("ack+");
    List<Integer> kinds = new ArrayList<>();
    for (String k : f[15].split(",")) {
      Integer n = integer(k.trim());
      if (n != null) kinds.add(n);
    }
    Long tsval = longValue(first(f[16]));
    Long tsecr = longValue(first(f[17]));
    if (kinds.contains(8)) {
      if (tsval != null && tsval == 0) q.add("ts1-");
      if (!ack && tsecr != null && tsecr != 0) q.add("ts2+");
    }
    Integer scale = integer(first(f[14]));
    if (scale != null && scale > 14) q.add("exws");
    Integer len = integer(first(f[18]));
    return new Observation(side, v6 ? 6 : 4, ttl, olen, integer(first(f[12])), window, scale,
        TcpFingerprints.layout(kinds), q, len != null && len > 0);
  }

  /** Accumulates each host's matches, by side and label. */
  static final class Tally {
    private final List<TcpFingerprints.Signature> signatures;
    private final Map<String, Map<String, Acc>> byHost = new LinkedHashMap<>(); // ip|side → label → acc
    /** Each distinct observation's match, a miss included (an empty Optional): a scan repeats both. */
    private final Map<String, java.util.Optional<Match>> cache = new HashMap<>();
    int packets;

    Tally(List<TcpFingerprints.Signature> signatures) {
      this.signatures = signatures;
    }

    private static final class Acc {
      Match match;
      int count;
      final Map<String, Integer> seen = new HashMap<>();
    }

    void accept(String[] f) {
      Observation o = observe(f);
      if (o == null) return;
      packets++;
      String key = first(f[0]) + "|" + o.side();
      if (!byHost.containsKey(key) && byHost.size() >= MAX_HOSTS) return;
      String sig = o.signature();
      // Most handshakes repeat one stack's signature: match each distinct one once. The raw TTL is
      // part of it, since the signature shows the rounded one and the match tests the hops.
      Match m = cache.computeIfAbsent(o.side() + "|" + o.ttl() + "|" + sig,
          k -> java.util.Optional.ofNullable(TcpFingerprints.match(o, signatures))).orElse(null);
      if (m == null) return;
      Acc a = byHost.computeIfAbsent(key, k -> new LinkedHashMap<>()).computeIfAbsent(m.label(), k -> new Acc());
      a.match = a.match == null || m.confidence() > a.match.confidence() ? m : a.match;
      a.count++;
      a.seen.merge(sig, 1, Integer::sum);
    }

    /** Each host's best guess per side: its most frequent label, then the most confident. */
    List<Guess> guesses() {
      List<Guess> out = new ArrayList<>();
      byHost.forEach((key, labels) -> {
        String[] k = key.split("\\|", 2);
        Acc best = null;
        for (Acc a : labels.values()) {
          if (best == null || a.count > best.count
              || (a.count == best.count && a.match.confidence() > best.match.confidence())) {
            best = a;
          }
        }
        if (best == null) return;
        String seen = best.seen.entrySet().stream().max(Map.Entry.comparingByValue()).map(Map.Entry::getKey).orElse("");
        var s = best.match.signature();
        out.add(new Guess(k[0], Side.valueOf(k[1]), s.name(), s.flavor(), s.osClass(), s.kind(), s.source(),
            best.match.confidence(), best.match.fuzzy(), seen, s.raw(), best.count));
      });
      return out;
    }
  }

  /**
   * The device-type votes the guesses cast (#1487), beside LLDP's: Windows → a desktop, iOS or
   * Android → mobile, Apple's shared macOS/iOS stack → split between them. Linux and the rest cast
   * none (they run on anything), nor does a tool's fingerprint. Weighed by the guess's confidence,
   * below what a device says about itself.
   */
  public static Map<String, List<ClassificationHint>> deviceVotes(List<Guess> guesses) {
    Map<String, List<ClassificationHint>> out = new LinkedHashMap<>();
    for (Guess g : guesses) {
      if (g.tool() || g.side() != Side.REQUEST) continue; // a server's stack says little of the device
      String name = g.name().toLowerCase(java.util.Locale.ROOT);
      String flavor = g.flavor() == null ? "" : g.flavor().toLowerCase(java.util.Locale.ROOT);
      int w = Math.max(5, g.confidence() / 4); // 80 → 20, 65 → 16, 45 → 11
      String source = "TCP SYN fingerprint: " + g.label() + " (" + g.source() + ", confidence " + g.confidence() + ")";
      List<ClassificationHint> votes = new ArrayList<>();
      if (name.equals("windows")) votes.add(new ClassificationHint(source, "LAPTOP_DESKTOP", w));
      else if (name.equals("ios") || flavor.equals("ios") || name.equals("android")) votes.add(new ClassificationHint(source, "MOBILE", w));
      else if (name.equals("apple") || name.equals("mac os x")) {
        votes.add(new ClassificationHint(source, "LAPTOP_DESKTOP", w / 2));
        votes.add(new ClassificationHint(source, "MOBILE", w / 2));
      }
      if (!votes.isEmpty()) out.computeIfAbsent(g.ip(), k -> new ArrayList<>()).addAll(votes);
    }
    return out;
  }

  private static String first(String raw) {
    if (raw == null) return null;
    String v = raw.split(",", 2)[0].trim();
    return v.isEmpty() ? null : v;
  }

  private static Integer integer(String s) {
    try {
      return s == null ? null : Integer.valueOf(s.trim());
    } catch (NumberFormatException e) {
      return null;
    }
  }

  private static Long longValue(String s) {
    try {
      return s == null ? null : Long.valueOf(s.trim());
    } catch (NumberFormatException e) {
      return null;
    }
  }

  private static Long hex(String s) {
    if (s == null) return null;
    try {
      return s.startsWith("0x") ? Long.parseLong(s.substring(2), 16) : Long.parseLong(s);
    } catch (NumberFormatException e) {
      return null;
    }
  }
}
