package com.tracepcap.report;

import com.tracepcap.analysis.dto.occupancy.HostOccupancyResponse;
import com.tracepcap.analysis.dto.segments.NetworkSegmentsResponse;
import com.tracepcap.analysis.spi.HostClassificationLookup.HostFacts;
import com.tracepcap.common.net.CidrBlock;
import com.tracepcap.common.net.IpLocality;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * What to call an address in the report: the name of the device that held it at that moment, the
 * network it's on, and for an internet address its organisation. An address two devices held in
 * turn is named by whichever held it at the time asked about, so a flagged conversation is pinned
 * on the right device.
 */
final class ReportNames {

  private final Map<String, HostFacts> hosts = new HashMap<>();
  private final Map<String, List<HostOccupancyResponse.Occupancy>> shared = new HashMap<>();
  private final Map<String, String> networkOf = new HashMap<>();
  private final List<NetworkSegmentsResponse.Segment> segments;
  private final Set<String> gateways = new HashSet<>();
  private final Map<String, String> orgs;
  /** Each internet host's org kind from its traffic group (#295); absent for analyst labels. */
  private final Map<String, String> orgKinds;
  /** Each host's best OS guess and the analyst's role label (#1665), when known. */
  private Map<String, String> osByIp = Map.of();
  private Map<String, String> roleByIp = Map.of();

  ReportNames(
      List<HostFacts> hostFacts,
      List<HostOccupancyResponse.ReusedAddress> sharedAddresses,
      NetworkSegmentsResponse networks,
      Map<String, String> orgByIp) {
    this(hostFacts, sharedAddresses, networks, orgByIp, Map.of());
  }

  ReportNames(
      List<HostFacts> hostFacts,
      List<HostOccupancyResponse.ReusedAddress> sharedAddresses,
      NetworkSegmentsResponse networks,
      Map<String, String> orgByIp,
      Map<String, String> orgKindByIp) {
    for (HostFacts h : hostFacts) if (h.ip() != null) hosts.putIfAbsent(h.ip(), h);
    for (var r : sharedAddresses) shared.put(r.ip(), r.occupancies());
    this.segments = networks == null ? List.of() : networks.segments();
    for (var s : segments) {
      if (s.routers() != null) gateways.addAll(s.routers());
      // Not a link-local router address: fe80::1 is on every VLAN, so it names no one network.
      if (s.routers() != null) {
        s.routers().stream().filter(ip -> !IpLocality.isLinkLocal(ip)).forEach(ip -> networkOf.put(ip, s.label()));
      }
      for (var c : s.clients()) networkOf.put(c.ip(), s.label());
    }
    this.orgs = orgByIp == null ? Map.of() : orgByIp;
    this.orgKinds = orgKindByIp == null ? Map.of() : orgKindByIp;
  }

  /** The device's name at that moment, or null when the capture never named it. */
  String name(String ip, LocalDateTime at) {
    if (ip == null) return null;
    var holders = shared.get(ip);
    if (holders != null) {
      var h = holderAt(holders, at);
      if (h != null) return h.getHostname() != null ? h.getHostname() : h.getMac();
    }
    HostFacts f = hosts.get(ip);
    if (f != null && f.hostname() != null && !f.hostname().isBlank()) return f.hostname();
    if (gateways.contains(ip)) return "Gateway";
    return null;
  }

  /** "LAPTOP-ANNA", else the address with its organisation for an internet host, else the address. */
  String label(String ip, LocalDateTime at) {
    String n = name(ip, at);
    if (n != null && !"Gateway".equals(n)) return n;
    if (n != null) return "Gateway " + ip;
    String org = shortOrg(orgs.get(ip));
    return org != null ? ip + " (" + org + ")" : String.valueOf(ip);
  }

  /** "Microsoft Corporation (AS8068)" → "Microsoft"; null for no organisation or an unknown one. */
  static String shortOrg(String org) {
    if (org == null) return null;
    String o = org.replaceAll("\\s*\\(AS\\d+\\)$", "").trim();
    if (o.toLowerCase().startsWith("unknown")) return null;
    return ReportService.vendor(o);
  }

  /** Adds each host's OS and role label, for the host table and sentences. */
  ReportNames withHostDetails(Map<String, String> osByIp, Map<String, String> roleByIp) {
    this.osByIp = osByIp == null ? Map.of() : osByIp;
    this.roleByIp = roleByIp == null ? Map.of() : roleByIp;
    return this;
  }

  /** The host's best OS guess ("Windows 10 or 11"), or null. */
  String os(String ip) {
    return osByIp.get(ip);
  }

  /** The analyst's role label for the host ("Payroll file server"), or null. */
  String role(String ip) {
    return roleByIp.get(ip);
  }

  /** Who was signed in on the host (its one account), or null. */
  String user(String ip) {
    HostFacts h = hosts.get(ip);
    return h == null || h.loggedInUser() == null || h.loggedInUser().isBlank() ? null : h.loggedInUser();
  }

  /** "Visitors-iPhone (10.20.20.51, guest.office.example (VLAN 20))", for a sentence. */
  String describe(String ip, LocalDateTime at) {
    String n = name(ip, at);
    String where = networkOf(ip);
    String org = shortOrg(orgs.get(ip));
    StringBuilder sb = new StringBuilder();
    sb.append(n != null ? n : ip);
    List<String> parts = new java.util.ArrayList<>();
    if (n != null) parts.add(ip);
    // What the analyst calls it and who was on it (#1665), before where it is. Not for an address
    // several devices held in turn: those facts are the address's, not this holder's.
    boolean oneDevice = shared.getOrDefault(ip, List.of()).size() <= 1;
    String role = oneDevice ? role(ip) : null;
    if (role != null) parts.add(role);
    String user = oneDevice ? user(ip) : null;
    if (user != null) parts.add("signed in: " + user);
    if (where != null) parts.add(where);
    else if (org != null) {
      // An internet host's organisation, with what kind it is when known (#295).
      // The group's kind, never a re-read of the label: an analyst's "Acme Cloud Backup" is theirs.
      String kind = com.tracepcap.common.net.OrgKind.of(orgKinds.get(ip)).phrase();
      parts.add(kind.isEmpty() ? org : org + ", " + kind);
    }
    if (!parts.isEmpty()) sb.append(" (").append(String.join(", ", parts)).append(")");
    return sb.toString();
  }

  /** The network an address is on, from DHCP or its router's advertised prefixes, or null. */
  String networkOf(String ip) {
    String known = networkOf.get(ip);
    if (known != null) return known;
    for (var s : segments) {
      if (s.cidr() != null && CidrBlock.contains(s.cidr(), ip)) return s.label();
      if (s.prefixes() != null && s.prefixes().stream().anyMatch(p -> CidrBlock.contains(p, ip))) return s.label();
    }
    return null;
  }

  String org(String ip) {
    return orgs.get(ip);
  }

  boolean isGateway(String ip) {
    return gateways.contains(ip);
  }

  HostFacts facts(String ip) {
    return hosts.get(ip);
  }

  static HostOccupancyResponse.Occupancy holderAt(
      List<HostOccupancyResponse.Occupancy> holders, LocalDateTime at) {
    if (holders.isEmpty()) return null;
    if (at == null) return holders.get(0);
    for (var h : holders) {
      boolean started = h.getStartsAt() == null || !at.isBefore(h.getStartsAt());
      boolean notEnded = h.getEndsAt() == null || at.isBefore(h.getEndsAt());
      if (started && notEnded) return h;
    }
    return holders.get(holders.size() - 1);
  }
}
