package com.tracepcap.analysis.service;

import com.tracepcap.common.net.TsharkFields;
import static com.tracepcap.common.net.FlowKey.canonicalFlowKey;
import static com.tracepcap.common.net.FlowKey.ipPairKey;

import com.tracepcap.analysis.spi.ExtractionManifest;
import com.tracepcap.analysis.spi.ExtractionTarget;
import com.tracepcap.analysis.spi.Extractor;
import com.tracepcap.common.stage.Tier;

import java.io.BufferedReader;
import java.io.File;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

/**
 * Runs tshark as a subprocess to obtain Wireshark's dissector-based protocol label and HTTP
 * User-Agent strings for each conversation in a single pass.
 *
 * <p>Uses: {@code tshark -r <file> -T fields -e ip.src -e ip.dst ... -e _ws.col.Protocol -e
 * http.user_agent}
 *
 * <p>Responsibility split:
 *
 * <ul>
 *   <li>nDPI ({@link NdpiService}) — sets {@code appName} and {@code category} (application-layer
 *       identification, e.g. "YouTube", "WhatsApp")
 *   <li>tshark (this service) — sets {@code tsharkProtocol} (protocol-layer label, e.g. "TLS",
 *       "HTTP", "QUIC") and {@code httpUserAgents}
 * </ul>
 *
 * <p>Both values are shown in the UI as complementary information.
 *
 * <p>Gracefully degrades: if tshark is not available, all {@code tsharkProtocol} and {@code
 * httpUserAgents} fields remain null and analysis continues normally.
 */
@Slf4j
@Service
public class TsharkEnrichmentService implements Extractor {

  @Override
  public String name() {
    return ExtractionManifest.TSHARK_ENRICHMENT;
  }

  @Override
  public Tier tier() {
    return Tier.DETERMINISTIC;
  }

  @Override
  public String manifestKey() {
    return ExtractionManifest.TSHARK_ENRICHMENT;
  }

  /**
   * Runs after nDPI (order 10): this reads fields nDPI populates. See Extractor#order() for why an
   * integer is a poor way to say that.
   */
  @Override
  public int order() {
    return 20;
  }

  /**
   * Tied to the nDPI toggle, which is how the pipeline has always gated it — the two ran inside one
   * if-block. Preserved rather than "fixed": decoupling them is a behaviour change for users who
   * turned nDPI off, and belongs in its own slice.
   */
  @Override
  public boolean enabledFor(ExtractionTarget target) {
    return target.file().isEnableNdpi();
  }

  @Override
  public Outcome extract(ExtractionTarget target) {
    enrich(target.capture(), target.conversations());
    return Outcome.completed("tshark enrichment ran");
  }

  /**
   * The tshark pass needs only the file, so it runs before the pipeline's transaction (#409). The
   * nDPI dependency noted on {@link #order()} is in the apply half, which still runs after nDPI's.
   */
  @Override
  public Prepared prepare(ExtractionTarget target) {
    TsharkPass pass = new TsharkPass();
    runTshark(target.capture(), pass.flowFreq, pass.ipPairFreq, pass.userAgentMap, pass.vlanMap, pass.fragmentMap);
    return conversations -> {
      applyPass(pass, conversations);
      return Outcome.completed("tshark enrichment ran");
    };
  }

  /** The output of one tshark pass, held between {@link #prepare} and its apply. */
  static final class TsharkPass {
    final Map<String, Map<String, Integer>> flowFreq = new HashMap<>();
    final Map<String, Map<String, Integer>> ipPairFreq = new HashMap<>();
    final Map<String, Set<String>> userAgentMap = new HashMap<>();
    /** Canonical flow key → the first 802.1Q VLAN its frames carried (#464). */
    final Map<String, Integer> vlanMap = new HashMap<>();
    /**
     * Canonical flow key → each reassembly as {epoch millis, fragments} (#345). Kept apart by time
     * so conversations reusing one 5-tuple each count only their own.
     */
    final Map<String, List<long[]>> fragmentMap = new HashMap<>();
  }

  private static final String TSHARK_BINARY = "tshark";

  /** Normalise IANA keyword names to match what tshark/nDPI emit. */
  private static final Map<String, String> KEYWORD_OVERRIDES =
      Map.of("IPv6-ICMP", "ICMPv6", "OSPFIGP", "OSPF");

  /** ip.proto number → transport protocol name, loaded from IANA registry CSV. */
  private static final Map<String, String> IP_PROTO = loadIanaProtocolNumbers();

  private static Map<String, String> loadIanaProtocolNumbers() {
    Map<String, String> map = new HashMap<>();
    try (InputStream is =
        TsharkEnrichmentService.class.getResourceAsStream("/iana/protocol-numbers.csv")) {
      if (is == null) {
        log.warn("IANA protocol numbers CSV not found on classpath");
        return Collections.emptyMap();
      }
      try (BufferedReader br = new BufferedReader(new InputStreamReader(is))) {
        br.readLine(); // skip header
        String line;
        while ((line = br.readLine()) != null) {
          String[] cols = line.split(",", 3);
          if (cols.length < 2 || cols[1].isBlank()) continue;
          String keyword = cols[1].trim();
          keyword = KEYWORD_OVERRIDES.getOrDefault(keyword, keyword.toUpperCase());
          map.put(cols[0].trim(), keyword);
        }
      }
    } catch (Exception e) {
      log.warn("Could not load IANA protocol numbers", e);
    }
    return Collections.unmodifiableMap(map);
  }

  // ---------------------------------------------------------------------------
  // Public API
  // ---------------------------------------------------------------------------

  /**
   * Enriches each conversation with Wireshark's dissector-based protocol label ({@code
   * tsharkProtocol}) and any HTTP User-Agent strings ({@code httpUserAgents}). Both are extracted
   * in a single tshark pass. Does not modify {@code appName} — that is owned by nDPI.
   */
  public void enrich(File pcapFile, List<PcapParserService.ConversationInfo> conversations) {
    if (conversations.isEmpty()) return;
    TsharkPass pass = new TsharkPass();
    runTshark(pcapFile, pass.flowFreq, pass.ipPairFreq, pass.userAgentMap, pass.vlanMap, pass.fragmentMap);
    applyPass(pass, conversations);
  }

  /** Maps one tshark pass onto conversations. Shared by {@link #enrich} and {@link #prepare}. */
  void applyPass(TsharkPass pass, List<PcapParserService.ConversationInfo> conversations) {
    if (conversations.isEmpty()) return;
    Map<String, Map<String, Integer>> flowFreq = pass.flowFreq;
    Map<String, Map<String, Integer>> ipPairFreq = pass.ipPairFreq;
    Map<String, Set<String>> userAgentMap = pass.userAgentMap;

    int protoEnriched = 0;
    int uaEnriched = 0;
    for (PcapParserService.ConversationInfo conv : conversations) {
      String key =
          canonicalFlowKey(
              conv.getSrcIp(),
              conv.getSrcPort(),
              conv.getDstIp(),
              conv.getDstPort(),
              transportOf(conv));

      Map<String, Integer> freq = lookupFreq(conv, flowFreq, ipPairFreq);
      String detected = (freq != null) ? selectBestProtocol(freq) : null;
      if (detected != null) {
        conv.setTsharkProtocol(detected);
        protoEnriched++;
      }

      Set<String> agents = userAgentMap.get(key);
      if (agents != null && !agents.isEmpty()) {
        conv.setHttpUserAgents(new ArrayList<>(agents));
        uaEnriched++;
      }
      int fragments = fragmentsWithin(pass.fragmentMap.get(key), conv);
      if (fragments > 0) conv.setFragmentedPackets(fragments);
      Integer vlan = pass.vlanMap.get(key);
      if (vlan != null && vlan != MIXED_VLANS) conv.setVlanId(vlan);
    }
    log.info(
        "tshark enrichment: tsharkProtocol set on {}/{} conversations, "
            + "httpUserAgents set on {}/{} conversations",
        protoEnriched,
        conversations.size(),
        uaEnriched,
        conversations.size());
  }

  // ---------------------------------------------------------------------------
  // Internal
  // ---------------------------------------------------------------------------

  /**
   * Runs a single tshark pass that collects both protocol-frequency data and HTTP User-Agent values
   * for every packet in the file.
   *
   * <p>Field order (0-indexed): 0=ip.src, 1=ip.dst, 2=ipv6.src, 3=ipv6.dst, 4=tcp.srcport,
   * 5=tcp.dstport, 6=udp.srcport, 7=udp.dstport, 8=ip.proto, 9=ipv6.nxt, 10=frame.protocols,
   * 11=http.user_agent
   */
  private void runTshark(
      File pcapFile,
      Map<String, Map<String, Integer>> flowFreq,
      Map<String, Map<String, Integer>> ipPairFreq,
      Map<String, Set<String>> userAgentMap,
      Map<String, Integer> vlanMap,
      Map<String, List<long[]>> fragmentMap) {
    ProcessBuilder pb =
        new ProcessBuilder(
            TSHARK_BINARY,
            "-r",
            pcapFile.getAbsolutePath(),
            "-T",
            "fields",
            "-E",
            "separator=\t",
            "-e",
            "ip.src",
            "-e",
            "ip.dst",
            "-e",
            "ipv6.src",
            "-e",
            "ipv6.dst",
            "-e",
            "tcp.srcport",
            "-e",
            "tcp.dstport",
            "-e",
            "udp.srcport",
            "-e",
            "udp.dstport",
            "-e",
            "ip.proto",
            "-e",
            "ipv6.nxt",
            "-e",
            "frame.protocols",
            "-e",
            "http.user_agent",
            "-e",
            "vlan.id",
            "-e",
            "ieee8021ad.svid",
            "-e",
            "ip.fragment.count",
            "-e",
            "ipv6.fragment.count",
            "-e",
            "frame.time_epoch");
    pb.redirectErrorStream(false);

    try {
      Process process = pb.start();

      // Drain stderr in background to prevent blocking
      Thread errDrainer =
          new Thread(
              () -> {
                try (BufferedReader err =
                    new BufferedReader(new InputStreamReader(process.getErrorStream()))) {
                  String line;
                  while ((line = err.readLine()) != null) log.debug("tshark stderr: {}", line);
                } catch (Exception e) {
                  log.debug("Error draining tshark stderr", e);
                }
              });
      errDrainer.setDaemon(true);
      errDrainer.start();

      try (BufferedReader reader =
          new BufferedReader(new InputStreamReader(process.getInputStream()))) {
        String line;
        while ((line = reader.readLine()) != null) {
          parseLine(line, flowFreq, ipPairFreq, userAgentMap, vlanMap, fragmentMap);
        }
      }
      process.waitFor();
      log.debug("tshark scan complete: {} distinct flow keys", flowFreq.size());

    } catch (Exception e) {
      if (isNotFound(e)) {
        log.warn("tshark not found — skipping Wireshark protocol enrichment.");
      } else {
        log.warn("tshark enrichment failed: {}", e.getMessage());
      }
    }
  }

  /**
   * Parse one tshark tab-separated output line into the frequency and user-agent maps.
   *
   * <p>Field order matches the {@code -e} arguments above (0-indexed): 0=ip.src, 1=ip.dst,
   * 2=ipv6.src, 3=ipv6.dst, 4=tcp.srcport, 5=tcp.dstport, 6=udp.srcport, 7=udp.dstport, 8=ip.proto,
   * 9=ipv6.nxt, 10=frame.protocols, 11=http.user_agent, 12=vlan.id, 13=ieee8021ad.svid, 14=ip.fragment.count,
   * 15=ipv6.fragment.count, 16=frame.time_epoch
   */
  void parseLine(
      String line,
      Map<String, Map<String, Integer>> flowFreq,
      Map<String, Map<String, Integer>> ipPairFreq,
      Map<String, Set<String>> userAgentMap,
      Map<String, Integer> vlanMap,
      Map<String, List<long[]>> fragmentMap) {
    String[] f = line.split("\t", -1);
    if (f.length < 11) return;

    // Resolve IP (prefer v4, fall back to v6)
    String srcIp = !f[0].isEmpty() ? f[0] : (!f[2].isEmpty() ? f[2] : null);
    String dstIp = !f[1].isEmpty() ? f[1] : (!f[3].isEmpty() ? f[3] : null);
    if (srcIp == null || dstIp == null) return;

    // Ports — TCP fields take precedence over UDP
    Integer srcPort = parsePort(!f[4].isEmpty() ? f[4] : f[6]);
    Integer dstPort = parsePort(!f[5].isEmpty() ? f[5] : f[7]);

    // Transport protocol: from the ports present when there are any (an IPv6 datagram's ipv6.nxt is
    // its first extension header, 44 for a fragment, not UDP or TCP), else ip.proto / ipv6.nxt.
    String proto;
    if (!f[4].isEmpty() || !f[5].isEmpty()) proto = "TCP";
    else if (!f[6].isEmpty() || !f[7].isEmpty()) proto = "UDP";
    else proto = resolveProtoNumber(!f[8].isEmpty() ? f[8] : f[9]);

    String frameProtocols = f[10].trim();
    if (!frameProtocols.isEmpty()) {
      // Take the deepest protocol in the stack — the highest OSI layer Wireshark recognised.
      // Skip if it equals the transport-layer proto: those packets carry no app-layer signal.
      String topProto = extractAppLayerProto(frameProtocols, proto);
      if (topProto != null) {
        // Use a canonical (direction-independent) key so both A→B and B→A packets merge
        String key = canonicalFlowKey(srcIp, srcPort, dstIp, dstPort, proto);
        flowFreq.computeIfAbsent(key, k -> new HashMap<>()).merge(topProto, 1, Integer::sum);

        // Portless fallback (ICMP, OSPF, GRE, etc.)
        if (srcPort == null && dstPort == null) {
          ipPairFreq
              .computeIfAbsent(ipPairKey(srcIp, dstIp), k -> new HashMap<>())
              .merge(topProto, 1, Integer::sum);
        }
      }
    }

    // VLAN (#464): absent on untagged frames, which is normal. An 802.1ad outer tag (field 13,
    // ieee8021ad.svid) names the network when present; otherwise the first 802.1Q tag (field 12).
    // A flow whose tagged frames disagree (routed on a trunk: ingress on one VLAN, egress on
    // another) is marked mixed and gets no VLAN, rather than whichever came first.
    Integer vlan = f.length > 13 ? TsharkFields.vlanId(f[13]) : null;
    if (vlan == null && f.length > 12) vlan = TsharkFields.vlanId(f[12]);
    if (vlan != null) {
      int v = vlan;
      vlanMap.merge(canonicalFlowKey(srcIp, srcPort, dstIp, dstPort, proto), v,
          (seen, now) -> seen.equals(now) ? seen : MIXED_VLANS);
    }

    // IP fragmentation (fields 14/15, #345): Wireshark reassembles a fragmented datagram and writes
    // its fragment count on the frame that completes it, the one that carries the ports, so the
    // count lands on the right flow; later fragments alone have no ports to match.
    int fragments = fragmentCount(f, 14) + fragmentCount(f, 15);
    if (fragments > 0) {
      long at = epochMillis(f.length > 16 ? f[16] : "");
      fragmentMap.computeIfAbsent(canonicalFlowKey(srcIp, srcPort, dstIp, dstPort, proto), k -> new ArrayList<>())
          .add(new long[] {at, fragments});
    }

    // HTTP User-Agent (field 11 — present only for HTTP packets)
    if (f.length > 11) {
      String userAgent = f[11].trim();
      if (!userAgent.isEmpty()) {
        String key = canonicalFlowKey(srcIp, srcPort, dstIp, dstPort, proto);
        userAgentMap.computeIfAbsent(key, k -> new LinkedHashSet<>()).add(userAgent);
      }
    }
  }

  private Map<String, Integer> lookupFreq(
      PcapParserService.ConversationInfo conv,
      Map<String, Map<String, Integer>> flowFreq,
      Map<String, Map<String, Integer>> ipPairFreq) {
    String key =
        canonicalFlowKey(
            conv.getSrcIp(),
            conv.getSrcPort(),
            conv.getDstIp(),
            conv.getDstPort(),
            transportOf(conv));
    Map<String, Integer> freq = flowFreq.get(key);
    if (freq == null && conv.getSrcPort() == null && conv.getDstPort() == null) {
      freq = ipPairFreq.get(ipPairKey(conv.getSrcIp(), conv.getDstIp()));
    }
    return freq;
  }

  /**
   * Returns the most frequently seen application-layer protocol in the map. The map only contains
   * app-layer labels — transport-layer entries are excluded in {@link #parseLine} by comparing
   * against the known L4 proto.
   */
  private String selectBestProtocol(Map<String, Integer> freq) {
    // Normalise at storage time so the DB always holds clean values and
    // downstream queries can use a plain equality/IN predicate.
    return freq.entrySet().stream()
        .max(Map.Entry.comparingByValue())
        .map(e -> normalizeL7Protocol(e.getKey()))
        .orElse(null);
  }

  /**
   * Generic link/transport labels that can appear at the top of a {@code frame.protocols} stack
   * when Wireshark cannot dissect further. These are not application-layer identifiers and should
   * be suppressed, the same way the previous TRANSPORT_LAYER set was used.
   */
  private static final Set<String> NON_APP_PROTOCOLS =
      Set.of("DATA", "FRAME", "ETH", "ETHERNET", "SLL", "RAW");

  /** Maps an ip.proto number string to a protocol name, or falls back to the raw number. */
  static String resolveProtoNumber(String protoNum) {
    return IP_PROTO.getOrDefault(protoNum, protoNum.isEmpty() ? "UNKNOWN" : protoNum.toUpperCase());
  }

  /**
   * Returns the upperscased deepest protocol from a {@code frame.protocols} stack (e.g. {@code
   * "eth:ethertype:ip:tcp:http"} → {@code "HTTP"}), or {@code null} when the deepest entry equals
   * the known L4 transport proto or is a non-informative link/frame label.
   */
  static String extractAppLayerProto(String frameProtocols, String l4proto) {
    if (frameProtocols.isEmpty()) return null;
    String[] stack = frameProtocols.split(":");
    int i = stack.length - 1;
    // A body (an HTTP response's text, a mail's message, a certificate) is not the protocol that
    // carried it: "tcp:http:data-text-lines" is HTTP. Counting the body split one HTTP flow into
    // HTTP and DATA-TEXT-LINES, and the stored label missed the HTTP filter (#1327). Only above an
    // application protocol: "udp:xml" (WS-Discovery) has nothing else to call it.
    while (i > 0 && PAYLOAD_FORMATS.contains(stack[i].toUpperCase())
        && !isTransport(stack[i - 1], l4proto)) {
      i--;
    }
    String top = stack[i].toUpperCase();
    if (isTransport(top, l4proto)) return null;
    return top;
  }

  /**
   * The flow's transport or any other: {@code l4proto} comes from ip.proto, which tshark writes as
   * every occurrence ("1,17" for an ICMP error quoting UDP, "17,6" through a tunnel), so it alone
   * can miss the UDP right under the body.
   */
  private static boolean isTransport(String proto, String l4proto) {
    String up = proto.toUpperCase();
    return up.equalsIgnoreCase(l4proto) || TRANSPORTS.contains(up) || NON_APP_PROTOCOLS.contains(up);
  }

  private static final Set<String> TRANSPORTS = Set.of("TCP", "UDP", "SCTP", "UDPLITE", "DCCP");

  /**
   * Dissectors for what a protocol carries rather than for a protocol: bodies (HTTP's media types,
   * IMF for mail, SIP's SDP) and certificates (TLS's X.509 and PKIX). Seen on real captures as the deepest
   * entry of most HTTP response packets.
   */
  private static final Set<String> PAYLOAD_FORMATS =
      Set.of(
          "DATA", "DATA-TEXT-LINES", "URLENCODED-FORM", "MEDIA", "JSON", "XML", "PNG",
          "IMAGE-JFIF", "IMAGE-GIF", "MIME_MULTIPART", "IMF", "X509SAT", "X509AF", "X509CE",
          "X509IF", "PKIX1EXPLICIT", "PKIX1IMPLICIT", "PKCS-1", "SDP");

  /** Uppercase and strip a leading "The " article (e.g. "The Netherlands" → "NETHERLANDS"). */
  static String normalizeL7Protocol(String proto) {
    String upper = proto.toUpperCase();
    return upper.startsWith("THE ") ? upper.substring(4) : upper;
  }

  /** Fragments reassembled within the conversation's time (a second's slack each side). */
  static int fragmentsWithin(List<long[]> reassemblies, PcapParserService.ConversationInfo conv) {
    if (reassemblies == null) return 0;
    Long from = com.tracepcap.common.time.ServerTime.toEpochMilliOrNull(conv.getStartTime());
    Long to = com.tracepcap.common.time.ServerTime.toEpochMilliOrNull(conv.getEndTime());
    int sum = 0;
    for (long[] r : reassemblies) {
      boolean unknown = from == null || to == null || r[0] < 0;
      if (unknown || (r[0] >= from - 1000 && r[0] <= to + 1000)) sum += (int) r[1];
    }
    return sum;
  }

  /** tshark's frame.time_epoch ("1700000000.123456789") in milliseconds, or -1. */
  private static long epochMillis(String field) {
    if (field == null || field.isBlank()) return -1;
    try {
      return new java.math.BigDecimal(field.trim()).movePointRight(3).longValue();
    } catch (NumberFormatException e) {
      return -1;
    }
  }

  private static int fragmentCount(String[] f, int i) {
    if (f.length <= i || f[i].isBlank()) return 0;
    try {
      return Integer.parseInt(f[i].split(",", 2)[0].trim());
    } catch (NumberFormatException e) {
      return 0;
    }
  }

  /** A flow seen on more than one VLAN (routed on a trunk, #464): it isn't on one VLAN. */
  static final int MIXED_VLANS = -1;

  private Integer parsePort(String s) {
    if (s == null || s.isEmpty()) return null;
    try {
      return Integer.parseInt(s);
    } catch (NumberFormatException e) {
      return null;
    }
  }

  private boolean isNotFound(Exception e) {
    String msg = e.getMessage();
    return msg != null && (msg.contains("No such file") || msg.contains("error=2"));
  }

  /** The transport a flow record is matched by (TCP/UDP); the display label for older rows. */
  private static String transportOf(PcapParserService.ConversationInfo conv) {
    return conv.getTransport() != null ? conv.getTransport() : conv.getProtocol();
  }
}
