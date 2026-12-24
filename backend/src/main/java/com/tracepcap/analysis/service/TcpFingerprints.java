package com.tracepcap.analysis.service;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

/**
 * Passive OS fingerprints from a TCP SYN or SYN-ACK (#1487), matched the way p0f does it: the
 * initial TTL, IP options length, MSS, window size and scale, the TCP option order, a few quirks
 * (DF, IP ID, ECN, timestamps) and whether the SYN carried data.
 *
 * <p>Two signature files, both in p0f 3's format: TracePcap's own small set of current systems
 * ({@code osfp/tracepcap.fp}), checked first, then p0f's database ({@code osfp/p0f.fp}, LGPL),
 * which is older. An exact match is preferred; failing one, a match ignoring the quirks counts too,
 * at a lower confidence.
 */
public final class TcpFingerprints {

  private TcpFingerprints() {}

  /** A SYN (a client) or a SYN-ACK (a server). */
  public enum Side { REQUEST, RESPONSE }

  /** The quirks this matcher computes; a signature's others are ignored, never contradicted. */
  static final Set<String> KNOWN_QUIRKS = Set.of("df", "id+", "id-", "ecn", "ts1-", "ts2+", "ack+", "uptr+", "exws");

  /** The most a TTL can have dropped on the way: p0f's limit too. */
  static final int MAX_HOPS = 35;

  /**
   * One signature from a file.
   *
   * @param kind {@code s} specific or {@code g} generic
   * @param osClass {@code win}, {@code unix}, {@code other}, or {@code !} for a tool (not an OS)
   * @param source {@code tracepcap} or {@code p0f}
   */
  public record Signature(
      Side side, String kind, String osClass, String name, String flavor, String source,
      String ver, int ittl, int olen, String mss, String wsize, String scale, List<String> layout,
      Set<String> quirks, String pclass, String raw) {}

  /** What one packet showed, in the same terms. */
  public record Observation(
      Side side, int ver, int ttl, int olen, Integer mss, int window, Integer scale, List<String> layout,
      Set<String> quirks, boolean payload) {

    /** p0f's notation for it: {@code 4:64:0:1460:64240,7:mss,sok,ts,nop,ws:df,id+:0}. */
    public String signature() {
      return ver + ":" + initialTtl(ttl) + ":" + olen + ":" + (mss == null ? "*" : mss) + ":" + window + ","
          + (scale == null ? 0 : scale) + ":" + String.join(",", layout) + ":" + String.join(",", sorted(quirks))
          + ":" + (payload ? "+" : "0");
    }
  }

  /**
   * A match.
   *
   * @param fuzzy matched with the quirks ignored
   */
  public record Match(Signature signature, boolean fuzzy) {

    /** 0 to 100: ours over p0f's (which predates current systems), specific over generic, exact over fuzzy. */
    public int confidence() {
      int c = "tracepcap".equals(signature.source()) ? 80 : 65;
      if ("g".equals(signature.kind())) c -= 20;
      if (fuzzy) c -= 20;
      return Math.max(10, c);
    }

    /** "Windows 10 or 11", "Linux 3.11 and newer". */
    public String label() {
      String f = signature.flavor();
      return f == null || f.isBlank() ? signature.name() : signature.name() + " " + f;
    }
  }

  private static volatile List<Signature> bundled;

  /** TracePcap's signatures, then p0f's, read once. */
  public static List<Signature> bundled() {
    if (bundled == null) {
      synchronized (TcpFingerprints.class) {
        if (bundled == null) {
          List<Signature> all = new ArrayList<>(load("osfp/tracepcap.fp", "tracepcap"));
          all.addAll(load("osfp/p0f.fp", "p0f"));
          bundled = List.copyOf(all);
        }
      }
    }
    return bundled;
  }

  private static List<Signature> load(String resource, String source) {
    try (InputStream in = TcpFingerprints.class.getClassLoader().getResourceAsStream(resource)) {
      if (in == null) return List.of();
      return parse(new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8)).lines().toList(), source);
    } catch (Exception e) {
      return List.of();
    }
  }

  /** The TCP signatures in a p0f-format file: the {@code [tcp:request]} and {@code [tcp:response]} sections. */
  static List<Signature> parse(List<String> lines, String source) {
    List<Signature> out = new ArrayList<>();
    Side side = null;
    String[] label = null;
    for (String raw : lines) {
      String line = raw.strip();
      if (line.isEmpty() || line.startsWith(";")) continue;
      if (line.startsWith("[")) {
        side = line.equals("[tcp:request]") ? Side.REQUEST : line.equals("[tcp:response]") ? Side.RESPONSE : null;
        label = null;
        continue;
      }
      if (side == null) continue;
      int eq = line.indexOf('=');
      if (eq < 0) continue;
      String key = line.substring(0, eq).strip();
      String value = line.substring(eq + 1).strip();
      if (key.equals("label")) {
        label = value.split(":", 4);
        if (label.length < 3) label = null;
      } else if (key.equals("sig") && label != null) {
        Signature s = signature(side, label, source, value);
        if (s != null) out.add(s);
      }
    }
    return out;
  }

  private static Signature signature(Side side, String[] label, String source, String sig) {
    String[] f = sig.split(":", -1);
    if (f.length != 8) return null;
    String[] ws = f[4].split(",", -1);
    if (ws.length != 2) return null;
    int ittl;
    try {
      ittl = Integer.parseInt(f[1].replaceAll("[^0-9].*$", ""));
    } catch (NumberFormatException e) {
      return null;
    }
    int olen;
    try {
      olen = Integer.parseInt(f[2]);
    } catch (NumberFormatException e) {
      olen = 0;
    }
    List<String> layout = f[5].isBlank() ? List.of() : List.of(f[5].split(","));
    Set<String> quirks = f[6].isBlank() ? Set.of() : Set.of(f[6].split(","));
    return new Signature(side, label[0], label[1], label[2], label.length > 3 ? label[3] : "", source,
        f[0], ittl, olen, f[3], ws[0], ws[1], layout, quirks, f[7], sig);
  }

  /** The first signature it matches exactly, else the first it matches with the quirks ignored. */
  public static Match match(Observation o, List<Signature> signatures) {
    for (Signature s : signatures) if (matches(o, s, false)) return new Match(s, false);
    for (Signature s : signatures) if (matches(o, s, true)) return new Match(s, true);
    return null;
  }

  static boolean matches(Observation o, Signature s, boolean fuzzy) {
    if (s.side() != o.side()) return false;
    if (!s.ver().equals("*") && !s.ver().equals(String.valueOf(o.ver()))) return false;
    if (o.ttl() > s.ittl() || s.ittl() - o.ttl() > MAX_HOPS) return false;
    if (s.olen() != o.olen()) return false;
    if (!s.mss().equals("*") && (o.mss() == null || !s.mss().equals(String.valueOf(o.mss())))) return false;
    if (!windowMatches(s.wsize(), o)) return false;
    int scale = o.scale() == null ? 0 : o.scale();
    if (!s.scale().equals("*") && !s.scale().equals(String.valueOf(scale))) return false;
    if (!layoutMatches(s.layout(), o.layout())) return false;
    if (!s.pclass().equals("*") && !s.pclass().equals(o.payload() ? "+" : "0")) return false;
    if (fuzzy) return true;
    for (String q : KNOWN_QUIRKS) {
      if (s.quirks().contains(q) != o.quirks().contains(q)) return false;
    }
    return true;
  }

  private static boolean windowMatches(String w, Observation o) {
    try {
      if (w.equals("*")) return true;
      if (w.startsWith("mss*")) return o.mss() != null && o.window() == o.mss() * Integer.parseInt(w.substring(4));
      if (w.startsWith("mtu*")) {
        if (o.mss() == null) return false;
        int mtu = o.mss() + (o.ver() == 6 ? 60 : 40);
        return o.window() == mtu * Integer.parseInt(w.substring(4));
      }
      if (w.startsWith("%")) {
        int n = Integer.parseInt(w.substring(1));
        return n > 0 && o.window() % n == 0;
      }
      return o.window() == Integer.parseInt(w);
    } catch (NumberFormatException e) {
      return false;
    }
  }

  /** The option order, an end-of-options pad matching whatever its length. */
  private static boolean layoutMatches(List<String> sig, List<String> seen) {
    if (sig.size() != seen.size()) return false;
    for (int i = 0; i < sig.size(); i++) {
      String a = sig.get(i).startsWith("eol") ? "eol" : sig.get(i);
      String b = seen.get(i).startsWith("eol") ? "eol" : seen.get(i);
      if (!a.equals(b)) return false;
    }
    return true;
  }

  /** The TTL a stack most likely sent: 32, 64, 128 or 255. */
  public static int initialTtl(int observed) {
    if (observed <= 32) return 32;
    if (observed <= 64) return 64;
    if (observed <= 128) return 128;
    return 255;
  }

  /** p0f's option names for TCP option kinds, in packet order. */
  static List<String> layout(List<Integer> kinds) {
    List<String> out = new ArrayList<>();
    for (int k : kinds) {
      out.add(switch (k) {
        case 0 -> "eol+0";
        case 1 -> "nop";
        case 2 -> "mss";
        case 3 -> "ws";
        case 4 -> "sok";
        case 5 -> "sack";
        case 8 -> "ts";
        default -> "?" + k;
      });
    }
    return out;
  }

  private static List<String> sorted(Set<String> s) {
    return s.stream().sorted().toList();
  }
}
