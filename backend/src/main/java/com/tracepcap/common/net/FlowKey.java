package com.tracepcap.common.net;

import java.util.Locale;

/**
 * The one way to key a flow by its endpoints (#426).
 *
 * <p>The parser builds conversations under these keys, and each enricher (nDPI, tshark, Suricata)
 * looks its records up under them: four hand-written copies used to have to agree exactly, or an
 * enrichment landed on the wrong conversation. Keys live in memory for one analysis; none is stored.
 *
 * <ul>
 *   <li>{@link #flowKey}: one direction, {@code 10.0.0.1:5000->10.0.0.2:443/TCP}.
 *   <li>{@link #canonicalFlowKey}: the same with the endpoints in a fixed order, so A→B and B→A
 *       share it.
 *   <li>{@link #ipPairKey}: just the two addresses, either way round: the fallback for records with
 *       no ports, or whose transport name differs from the parser's.
 * </ul>
 */
public final class FlowKey {

  private FlowKey() {}

  /** One direction: {@code ip:port->ip2:port2/PROTO}; a missing port is "null", no protocol "". */
  public static String flowKey(String ip, Integer port, String ip2, Integer port2, String proto) {
    return ip + ":" + port + "->" + ip2 + ":" + port2 + "/"
        + (proto == null ? "" : proto.toUpperCase(Locale.ROOT));
  }

  /**
   * Both directions under one key: the endpoint whose address sorts first (as text) goes first, and
   * on the same address the lower port (a missing port lowest).
   */
  public static String canonicalFlowKey(
      String ip, Integer port, String ip2, Integer port2, String proto) {
    int cmp = ip.compareTo(ip2);
    if (cmp == 0) cmp = Integer.compare(port == null ? -1 : port, port2 == null ? -1 : port2);
    return cmp <= 0 ? flowKey(ip, port, ip2, port2, proto) : flowKey(ip2, port2, ip, port, proto);
  }

  /** The two addresses either way round: {@code IPPAIR:a<->b}, the one that sorts first first. */
  public static String ipPairKey(String ip, String ip2) {
    return ip.compareTo(ip2) <= 0 ? "IPPAIR:" + ip + "<->" + ip2 : "IPPAIR:" + ip2 + "<->" + ip;
  }
}
