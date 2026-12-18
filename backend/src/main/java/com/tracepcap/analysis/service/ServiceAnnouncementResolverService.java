package com.tracepcap.analysis.service;

import com.tracepcap.analysis.spi.ClassificationHint;
import com.tracepcap.common.net.TsharkFields;
import java.io.BufferedReader;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

/**
 * What devices on the local network announce they are (#1458, #343, #1460, #1461, #1462):
 *
 * <ul>
 *   <li><b>mDNS / DNS-SD</b> (UDP 5353): the services a device advertises ({@code _ipp._tcp},
 *       {@code _googlecast._tcp}) and their TXT records, which often name the model ({@code
 *       md=Chromecast Ultra}, {@code ty=HP LaserJet 400});
 *   <li><b>SSDP / UPnP</b> (UDP 1900): its device type ({@code urn:…:device:MediaRenderer:1}), its
 *       {@code SERVER} string, description URL and UUID;
 *   <li><b>WS-Discovery</b> (UDP 3702): its types ({@code pub:Computer}, ONVIF's {@code
 *       NetworkVideoTransmitter}) and scopes, where an ONVIF camera names its make and model;
 *   <li><b>NetBIOS browser</b> (UDP 138): a Windows host's name, version and roles;
 *   <li><b>SNMP v1/v2c</b>: an agent's sysDescr, sysName, sysLocation and sysObjectID (its vendor), with notes of the clear-text
 *       community and SetRequests sent to it.
 * </ul>
 *
 * Only announcements count: an mDNS response, an SSDP NOTIFY or search reply, a WS-Discovery
 * Hello or ProbeMatches. A client's query or search says what it looks for, not what it is.
 * <b>REPORTED</b>: the device says it, nothing checks it. One read-only tshark pass; never throws.
 */
@Slf4j
@Service
public class ServiceAnnouncementResolverService {

  /** The ports, and SSDP by its dissector: a device answers an M-SEARCH from any port. */
  static final String FILTER = "udp.port==5353 || udp.port==1900 || udp.port==3702 || ssdp || browser || snmp"
      + " || ospf.msg==1 || eigrp.opcode==5";

  static final String[] FIELDS = {
    "ip.src", "udp.srcport", "udp.dstport", "dns.flags.response", "dns.ptr.domain_name", "dns.resp.name",
    "dns.txt", "udp.payload", "dns.a", "dns.aaaa",
    // NetBIOS browser announcements (#1461), 10-15
    "browser.command", "browser.server", "browser.os_major", "browser.os_minor", "browser.server_type",
    "browser.comment",
    // SNMP (#1462), 16-20: the PDU type, the varbinds' OIDs and string values, the community
    "snmp.data", "snmp.name", "snmp.value.octets", "snmp.community", "ip.dst",
    // Routing hellos (#1463), 21-25: OSPF's message type, router ID and area; EIGRP's opcode and AS
    "ospf.msg", "ospf.srcrouter", "ospf.area_id", "eigrp.opcode", "eigrp.as",
    // SNMP (#1462), 26: the varbinds' OID-typed values (sysObjectID, the vendor's device OID)
    "snmp.value.oid"
  };

  // TXT values hold commas and semicolons, so fields and repeats split on control characters.
  static final String SEPARATOR = "\u001f";
  static final String AGGREGATOR = "\u001e";

  /** At most this many hosts announce per capture (each may use all three protocols). */
  static final int MAX_HOSTS = 5_000;

  /** A device's announcement votes below LLDP's (60): it's multicast anyone can send, and an app's. */
  static final int VOTE_WEIGHT = 40;

  /** What a device announced over one protocol. */
  public record Announcement(
      String ip, String protocol, String kind, String model, String name, List<String> services,
      Map<String, String> details, int count) {}

  public List<Announcement> resolve(File pcap) {
    Map<String, Builder> byHost = new LinkedHashMap<>();
    File out = null;
    try {
      out = File.createTempFile("tshark-announce-", ".tsv");
      List<String> cmd = TsharkFields.command(FIELDS, "tshark", "-r", pcap.getAbsolutePath(), "-Y", FILTER,
          "-T", "fields", "-E", "separator=" + SEPARATOR, "-E", "occurrence=a", "-E", "aggregator=" + AGGREGATOR);
      Process p = new ProcessBuilder(cmd).redirectOutput(out).redirectError(ProcessBuilder.Redirect.DISCARD).start();
      if (!p.waitFor(2, TimeUnit.MINUTES)) {
        p.destroyForcibly();
        log.warn("Service announcement pass timed out");
        return List.of();
      }
      try (BufferedReader br = java.nio.file.Files.newBufferedReader(out.toPath(), StandardCharsets.UTF_8)) {
        String line;
        while ((line = br.readLine()) != null) {
          try {
            accept(TsharkFields.fold(line.split(SEPARATOR, -1), FIELDS), byHost);
          } catch (RuntimeException e) {
            log.debug("Skipped a discovery packet: {}", e.getMessage()); // one bad row costs only itself
          }
        }
      }
    } catch (Exception e) {
      log.warn("Service announcement pass failed: {}", e.getMessage());
      return List.of();
    } finally {
      if (out != null && !out.delete()) out.deleteOnExit();
    }
    List<Announcement> result = finish(byHost);
    log.info("Service announcements: {} from {} host(s)", result.size(), result.stream().map(Announcement::ip).distinct().count());
    return result;
  }

  /** Key prefix of the SNMP request notes held for agents that may answer (never an entry itself). */
  static final String PENDING = "pending-snmp|";

  /** At most this many agents' request notes are held. */
  static final int MAX_PENDING = 20_000;

  /**
   * The announcements, each SNMP agent's with the notes of the requests sent to it (its clear-text
   * community, SetRequests). Requests to a host that never answered make no entry.
   */
  static List<Announcement> finish(Map<String, Builder> byHost) {
    List<Announcement> out = new ArrayList<>();
    for (var e : byHost.entrySet()) {
      if (e.getKey().startsWith(PENDING)) continue;
      Builder b = e.getValue();
      if ("SNMP".equals(b.protocol)) {
        Builder notes = byHost.get(PENDING + b.ip);
        if (notes != null) {
          notes.details.forEach((k, v) -> {
            if (k.equals("set-requests")) b.details.merge(k, v, (x, y) -> Integer.toString(Integer.parseInt(x) + Integer.parseInt(y)));
            else if (k.equals("community")) noteCommunity(b, v);
          });
        }
      }
      out.add(b.build());
    }
    return out;
  }

  /** One row: an mDNS response, an SSDP message or a WS-Discovery message. */
  static void accept(String[] f, Map<String, Builder> byHost) {
    if (f.length < FIELDS.length) return;
    String ip = first(f[0]);
    if (ip == null) return;
    // Both ports, which are often the same (mDNS goes 5353 to 5353).
    Set<String> ports = new java.util.HashSet<>(List.of(f[1].trim(), f[2].trim()));
    if (first(f[10]) != null) {
      netbios(f, ip, byHost);
      return;
    }
    if (first(f[16]) != null) {
      snmp(f, ip, byHost);
      return;
    }
    if ("1".equals(first(f[21])) || "5".equals(first(f[24]))) {
      routingHello(f, ip, byHost);
      return;
    }
    if (ports.contains("5353")) {
      if (!TsharkFields.isTrue(first(f[3]))) return; // a query
      // A sleep proxy or a Bonjour gateway answers for other devices: when the response gives
      // addresses and none is the sender's, its records are someone else's.
      List<String> addresses = new ArrayList<>(split(f[8]));
      addresses.addAll(split(f[9]));
      if (!addresses.isEmpty() && addresses.stream().noneMatch(a -> a.equalsIgnoreCase(ip))) return;
      Builder b = builder(byHost, ip, "mDNS");
      if (b == null) return;
      for (String name : split(f[4])) b.mdnsName(name);
      for (String name : split(f[5])) b.mdnsName(name);
      for (String txt : split(f[6])) b.txt(txt);
      b.count++;
    } else if (ports.contains("3702")) {
      String text = text(f[7]);
      if (text == null) return;
      Map<String, String> w = wsDiscovery(text);
      if (w == null) return; // a Probe, or not WS-Discovery
      Builder b = builder(byHost, ip, "WS-Discovery");
      if (b == null) return;
      b.wsd(w);
      b.count++;
    } else {
      // SSDP: on port 1900, or a reply to an M-SEARCH from another port (the ssdp dissector).
      String text = text(f[7]);
      if (text == null) return;
      Map<String, String> h = ssdpHeaders(text);
      if (h == null) return; // an M-SEARCH, or not SSDP
      if (!ports.contains("1900") && h.get("USN") == null && h.get("ST") == null) return;
      Builder b = builder(byHost, ip, "SSDP");
      if (b == null) return;
      b.ssdp(h);
      b.count++;
    }
  }

  /** A browser Host Announcement (0x01) or Local Master Announcement (0x0f): a Windows host's own. */
  static void netbios(String[] f, String ip, Map<String, Builder> byHost) {
    String cmd = first(f[10]).toLowerCase(Locale.ROOT);
    if (!cmd.equals("0x01") && !cmd.equals("0x0f") && !cmd.equals("1") && !cmd.equals("15")) return;
    Builder b = builder(byHost, ip, "NetBIOS");
    if (b == null) return;
    String server = clean(first(f[11]));
    if (server != null && !server.isEmpty()) b.instance = b.instance == null ? server : b.instance;
    Long type = hexOrNull(first(f[14]));
    if (type != null) {
      for (var e : SERVER_TYPE_FLAGS.entrySet()) {
        if ((type & e.getKey()) != 0 && b.services.size() < 30) b.services.add(e.getValue());
      }
      b.details.putIfAbsent("server-type", String.format("0x%08x", type));
    }
    String major = first(f[12]);
    String minor = first(f[13]);
    if (major != null && minor != null) {
      boolean unix = type != null && (type & 0x800) != 0;
      b.details.putIfAbsent("os-version", major + "." + minor);
      b.details.putIfAbsent("os", unix ? "Samba (announces " + major + "." + minor + ")" : windowsVersion(major + "." + minor));
    }
    String comment = clean(first(f[15]));
    if (comment != null && !comment.isEmpty()) b.details.putIfAbsent("comment", cut(comment, 200));
    b.count++;
  }

  /**
   * An OSPF or EIGRP Hello (#1463): a router announcing itself to its neighbours, with its router
   * ID and OSPF area or EIGRP autonomous system. Routing protocols run between routers, so a host
   * sending hellos is one (or a host running a routing daemon: still routing).
   */
  static void routingHello(String[] f, String ip, Map<String, Builder> byHost) {
    // OSPFv3 and EIGRP for IPv6 say hello from the router's link-local address, which isn't the host
    // anyone sees it as: no announcement there.
    if (com.tracepcap.common.net.IpLocality.isLinkLocal(ip)) return;
    boolean ospf = "1".equals(first(f[21]));
    Builder b = builder(byHost, ip, ospf ? "OSPF" : "EIGRP");
    if (b == null) return;
    if (ospf) {
      String rid = clean(first(f[22]));
      String area = clean(first(f[23]));
      if (rid != null) b.details.putIfAbsent("router-id", rid);
      if (area != null && b.services.size() < 30) b.services.add("OSPF area " + area);
    } else {
      String as = clean(first(f[25]));
      if (as != null && b.services.size() < 30) b.services.add("EIGRP AS " + as);
    }
    b.count++;
  }

  /** The SV_TYPE server-type bits, as the roles they name. */
  static final Map<Long, String> SERVER_TYPE_FLAGS;

  static {
    Map<Long, String> m = new LinkedHashMap<>();
    m.put(0x8L, "Domain controller");
    m.put(0x10L, "Backup domain controller");
    m.put(0x4L, "SQL server");
    m.put(0x8000L, "Windows server");
    m.put(0x2L, "File server");
    m.put(0x200L, "Print server");
    m.put(0x1L, "Workstation");
    m.put(0x1000L, "Windows workstation");
    m.put(0x800L, "Unix / Samba");
    m.put(0x80000L, "Domain master browser");
    m.put(0x40000L, "Master browser");
    m.put(0x20000L, "Backup browser");
    m.put(0x20L, "Time source");
    SERVER_TYPE_FLAGS = java.util.Collections.unmodifiableMap(m);
  }

  /** The Windows a browser OS version names: 10.0 is Windows 10, 11 or Server 2016 and later. */
  static String windowsVersion(String v) {
    return switch (v) {
      case "5.0" -> "Windows 2000";
      case "5.1" -> "Windows XP";
      case "5.2" -> "Windows XP x64 / Server 2003";
      case "6.0" -> "Windows Vista / Server 2008";
      case "6.1" -> "Windows 7 / Server 2008 R2";
      case "6.2" -> "Windows 8 / Server 2012";
      case "6.3" -> "Windows 8.1 / Server 2012 R2";
      case "10.0" -> "Windows 10 or 11 / Server 2016 or later";
      default -> "Windows (version " + v + ")";
    };
  }

  /** The SNMP OIDs read: sysDescr, sysName, sysLocation. */
  static final Map<String, String> SNMP_OIDS = Map.of(
      "1.3.6.1.2.1.1.1.0", "sysdescr", "1.3.6.1.2.1.1.5.0", "sysname", "1.3.6.1.2.1.1.6.0", "syslocation");

  /** sysObjectID: the vendor's OID for the device model (1.3.6.1.4.1.&lt;enterprise&gt;.…). */
  static final String SYS_OBJECT_ID = "1.3.6.1.2.1.1.2.0";

  /**
   * The system group's values that aren't strings (sysObjectID, sysUpTime, sysServices,
   * sysORLastChange): tshark lists only string values in {@code snmp.value.octets}, so these are
   * left out when lining the names up with the values. A response to "get the system group" holds
   * them beside sysDescr and sysName, and without this nothing in it would be read.
   */
  static final java.util.Set<String> NON_STRING_SYSTEM_OIDS =
      java.util.Set.of(SYS_OBJECT_ID, "1.3.6.1.2.1.1.3.0", "1.3.6.1.2.1.1.7.0", "1.3.6.1.2.1.1.8.0");

  /** IANA enterprise numbers of common network vendors, for a sysObjectID's maker. */
  static final Map<String, String> SNMP_ENTERPRISES = Map.ofEntries(
      Map.entry("9", "Cisco"), Map.entry("11", "HP"), Map.entry("2636", "Juniper"), Map.entry("311", "Microsoft"),
      Map.entry("8072", "Net-SNMP"), Map.entry("2011", "Huawei"), Map.entry("25506", "H3C"),
      Map.entry("12356", "Fortinet"), Map.entry("25461", "Palo Alto Networks"), Map.entry("14988", "MikroTik"),
      Map.entry("41112", "Ubiquiti"), Map.entry("6876", "VMware"), Map.entry("674", "Dell"),
      Map.entry("30065", "Arista"), Map.entry("4526", "Netgear"), Map.entry("171", "D-Link"),
      Map.entry("11863", "TP-Link"), Map.entry("3375", "F5"), Map.entry("2620", "Check Point"),
      Map.entry("1916", "Extreme Networks"), Map.entry("14823", "Aruba"), Map.entry("6574", "Synology"),
      Map.entry("24681", "QNAP"), Map.entry("1248", "Epson"), Map.entry("1602", "Canon"), Map.entry("2435", "Brother"),
      Map.entry("1347", "Kyocera"), Map.entry("367", "Ricoh"), Map.entry("318", "APC"), Map.entry("10418", "Avocent"));

  /** The vendor a sysObjectID names, or null: 1.3.6.1.4.1.9.1.1208 is Cisco's (enterprise 9). */
  static String snmpVendor(String sysObjectId) {
    String prefix = "1.3.6.1.4.1.";
    if (sysObjectId == null || !sysObjectId.startsWith(prefix)) return null;
    String rest = sysObjectId.substring(prefix.length());
    int dot = rest.indexOf('.');
    return SNMP_ENTERPRISES.get(dot < 0 ? rest : rest.substring(0, dot));
  }

  /**
   * An SNMP agent's GetResponse or Trap: its sysDescr, sysName and sysLocation (#1462). A request
   * counts against the agent it's sent to: that v1/v2c communities travel in the clear, and a
   * SetRequest is a write. The community's value isn't kept, only whether it's a default one.
   */
  static void snmp(String[] f, String ip, Map<String, Builder> byHost) {
    String pdu = first(f[16]);
    // Sent by the agent: a response, a trap, an inform (6), a v2 trap. The rest are a manager's requests.
    boolean fromAgent = "2".equals(pdu) || "4".equals(pdu) || "6".equals(pdu) || "7".equals(pdu);
    String community = first(f[19]);
    String note = community == null ? null
        : community.equals("public") || community.equals("private")
            ? "a default community (" + community + "), in clear text"
            : "a community string, in clear text (v1/v2c)";
    if (!fromAgent) {
      // A request makes no entry (the host may not be an agent, or not there): its notes wait for
      // the agent's answer. Only for a real host address, so a sweep or a broadcast can't fill up.
      String agent = first(f[20]);
      if (agent == null || !com.tracepcap.common.net.IpLocality.isHostAddress(agent)) return;
      String key = PENDING + agent;
      if (!byHost.containsKey(key) && byHost.keySet().stream().filter(k -> k.startsWith(PENDING)).count() >= MAX_PENDING) return;
      Builder pending = byHost.computeIfAbsent(key, k -> new Builder(agent, "SNMP"));
      if (note != null) noteCommunity(pending, note);
      if ("3".equals(pdu)) pending.details.merge("set-requests", "1", (x, y) -> Integer.toString(Integer.parseInt(x) + 1));
      return;
    }
    Builder b = builder(byHost, ip, "SNMP");
    if (b == null) return;
    if (note != null) noteCommunity(b, note);
    // Every varbind's OID and string value, empties kept, so they stay in line.
    List<String> oids = splitKeepingEmpty(f[17]);
    List<String> values = splitKeepingEmpty(f[18]);
    List<String> oidValues = splitKeepingEmpty(f.length > 26 ? f[26] : null);
    // sysObjectID is the one OID-typed value read: placeable only when it's the only one.
    if (oids.contains(SYS_OBJECT_ID) && oidValues.size() == 1) {
      String id = clean(oidValues.get(0));
      if (id != null && !id.isEmpty()) {
        b.details.putIfAbsent("sysobjectid", cut(id, 120));
        String vendor = snmpVendor(id);
        if (vendor != null) b.details.putIfAbsent("vendor", vendor);
      }
    }
    // Only string values are listed: line them up with the names of the string-valued varbinds.
    if (oids.size() != values.size()) {
      List<String> strings = oids.stream().filter(o -> !NON_STRING_SYSTEM_OIDS.contains(o)).toList();
      if (strings.size() == values.size()) oids = strings;
    }
    if (oids.size() == values.size()) {
      for (int i = 0; i < oids.size(); i++) snmpValue(b, oids.get(i), values.get(i));
    } else if (values.size() == 1) {
      // Fewer string values than varbinds: one value is placeable only when one OID is ours.
      List<String> ours = oids.stream().filter(SNMP_OIDS::containsKey).toList();
      if (ours.size() == 1 && oids.size() == 1) snmpValue(b, ours.get(0), values.get(0));
    }
    b.count++;
  }

  /** A default community outranks a custom one: it's the finding that matters. */
  static void noteCommunity(Builder b, String note) {
    String was = b.details.get("community");
    if (was == null || (!was.startsWith("a default") && note.startsWith("a default"))) b.details.put("community", note);
  }

  /** An aggregated field's values, an empty one kept in its place. */
  private static List<String> splitKeepingEmpty(String raw) {
    if (raw == null || raw.isEmpty()) return List.of();
    return List.of(raw.split(AGGREGATOR, -1));
  }

  private static void snmpValue(Builder b, String oid, String hexValue) {
    String key = SNMP_OIDS.get(oid);
    if (key == null) return;
    String v = clean(text(hexValue));
    if (v == null || v.isEmpty()) return;
    b.details.putIfAbsent(key, cut(v, 300));
    if (key.equals("sysname") && b.instance == null) b.instance = cut(v, 120);
  }

  private static Long hexOrNull(String s) {
    if (s == null) return null;
    try {
      return s.startsWith("0x") ? Long.parseLong(s.substring(2), 16) : Long.parseLong(s);
    } catch (NumberFormatException e) {
      return null;
    }
  }

  private static Builder builder(Map<String, Builder> byHost, String ip, String protocol) {
    String key = ip + "|" + protocol;
    if (!byHost.containsKey(key)) {
      long hosts = byHost.entrySet().stream().filter(e -> !e.getKey().startsWith(PENDING))
          .map(e -> e.getValue().ip).distinct().count();
      boolean known = byHost.entrySet().stream().anyMatch(e -> !e.getKey().startsWith(PENDING) && e.getValue().ip.equals(ip));
      if (!known && hosts >= MAX_HOSTS) return null;
    }
    return byHost.computeIfAbsent(key, k -> new Builder(ip, protocol));
  }

  /** The headers of an SSDP NOTIFY or search reply; null for an M-SEARCH or anything else. */
  static Map<String, String> ssdpHeaders(String text) {
    String[] lines = text.split("\r?\n");
    if (lines.length == 0) return null;
    String start = lines[0].trim().toUpperCase(Locale.ROOT);
    if (!start.startsWith("NOTIFY") && !start.startsWith("HTTP/1.1 200")) return null;
    Map<String, String> h = new LinkedHashMap<>();
    for (int i = 1; i < lines.length; i++) {
      int c = lines[i].indexOf(':');
      if (c <= 0) continue;
      h.putIfAbsent(lines[i].substring(0, c).trim().toUpperCase(Locale.ROOT), lines[i].substring(c + 1).trim());
    }
    return h;
  }

  private static final Pattern ACTION = Pattern.compile("<(?:\\w+:)?Action[^>]*>([^<]*)</", Pattern.CASE_INSENSITIVE);
  private static final Pattern TYPES = Pattern.compile("<(?:\\w+:)?Types[^>]*>([^<]*)</", Pattern.CASE_INSENSITIVE);
  private static final Pattern SCOPES = Pattern.compile("<(?:\\w+:)?Scopes[^>]*>([^<]*)</", Pattern.CASE_INSENSITIVE);
  private static final Pattern XADDRS = Pattern.compile("<(?:\\w+:)?XAddrs[^>]*>([^<]*)</", Pattern.CASE_INSENSITIVE);
  private static final Pattern MDNS_NAME = Pattern.compile("^(?:(.+?)\\.)?(_[A-Za-z0-9-]+\\._(?:tcp|udp))\\.local\\.?$");
  private static final Pattern ONVIF_SCOPE = Pattern.compile("onvif://www\\.onvif\\.org/(hardware|name|location|type)/(.+)");

  /** A WS-Discovery Hello or ProbeMatches' types, scopes and addresses; null for a Probe or Bye. */
  static Map<String, String> wsDiscovery(String xml) {
    Matcher a = ACTION.matcher(xml);
    if (!a.find()) return null;
    String action = a.group(1);
    if (!action.endsWith("/Hello") && !action.endsWith("/ProbeMatches") && !action.endsWith("/ResolveMatches")) {
      return null;
    }
    Map<String, String> w = new LinkedHashMap<>();
    put(w, "types", TYPES, xml);
    put(w, "scopes", SCOPES, xml);
    put(w, "xaddrs", XADDRS, xml);
    return w;
  }

  private static void put(Map<String, String> w, String key, Pattern p, String xml) {
    Matcher m = p.matcher(xml);
    if (m.find() && !m.group(1).isBlank()) w.put(key, m.group(1).trim().replaceAll("\\s+", " "));
  }

  /** Accumulates one host's announcements over one protocol. */
  static final class Builder {
    final String ip;
    final String protocol;
    final Set<String> services = new LinkedHashSet<>();
    final Map<String, String> details = new LinkedHashMap<>();
    String instance;
    int count;

    Builder(String ip, String protocol) {
      this.ip = ip;
      this.protocol = protocol;
    }

    /** "Living-Room-TV._googlecast._tcp.local" → service _googlecast._tcp, instance Living-Room-TV. */
    void mdnsName(String name) {
      String n = name.trim();
      // The DNS-SD service enumeration ("_services._dns-sd._udp.local") lists services, it isn't one.
      if (n.toLowerCase(Locale.ROOT).startsWith("_services._dns-sd._udp")) return;
      Matcher m = MDNS_NAME.matcher(n);
      if (!m.matches()) return;
      String svc = m.group(2).toLowerCase(Locale.ROOT);
      if (services.size() < 30) services.add(svc);
      if (m.group(1) != null && instance == null && !m.group(1).startsWith("_")) instance = clean(m.group(1));
    }

    void txt(String kv) {
      int eq = kv.indexOf('=');
      if (eq <= 0 || details.size() >= 40) return;
      String k = clean(kv.substring(0, eq)).toLowerCase(Locale.ROOT);
      String v = clean(kv.substring(eq + 1));
      if (!v.isEmpty() && v.length() <= 200) details.putIfAbsent(k, v);
    }

    void ssdp(Map<String, String> h) {
      String type = clean(h.getOrDefault("NT", h.get("ST")));
      if (type != null && !type.isEmpty() && services.size() < 30) services.add(type);
      for (String k : List.of("SERVER", "LOCATION", "USN")) {
        String v = clean(h.get(k));
        if (v != null && v.length() <= 300) details.putIfAbsent(k.toLowerCase(Locale.ROOT), v);
      }
    }

    void wsd(Map<String, String> w) {
      if (w.get("types") != null) {
        for (String t : clean(w.get("types")).split(" ")) if (!t.isEmpty() && services.size() < 30) services.add(t);
      }
      if (w.get("xaddrs") != null) details.putIfAbsent("xaddrs", cut(clean(w.get("xaddrs")), 300));
      if (w.get("scopes") != null) {
        for (String s : w.get("scopes").split(" ")) {
          Matcher m = ONVIF_SCOPE.matcher(s);
          if (m.matches()) details.putIfAbsent("onvif-" + m.group(1), clean(decode(m.group(2))));
        }
      }
    }

    Announcement build() {
      String kind = kind(protocol, services, details);
      return new Announcement(ip, protocol, kind, model(details), name(details, instance), List.copyOf(services),
          Map.copyOf(details), count);
    }
  }

  /** What the device is, from the services it announces: Printer, Camera, Media device, ... or null. */
  static String kind(String protocol, Set<String> services) {
    return kind(protocol, services, Map.of());
  }

  static String kind(String protocol, Set<String> services, Map<String, String> details) {
    if ("NetBIOS".equals(protocol)) {
      if (services.contains("Domain controller") || services.contains("Backup domain controller")) return "Domain controller";
      // Samba sets the Windows-server bits too, so its Unix bit is read first.
      if (services.contains("Unix / Samba")) return "File sharing";
      if (services.contains("Windows server") || services.contains("SQL server")) return "Server";
      if (services.contains("Windows workstation") || services.contains("Workstation")) return "Computer";
      return null;
    }
    if ("OSPF".equals(protocol) || "EIGRP".equals(protocol)) return "Router";
    if ("SNMP".equals(protocol)) {
      String d = details.getOrDefault("sysdescr", "").toLowerCase(Locale.ROOT);
      if (d.matches(".*(cisco ios|junos|juniper|routeros|mikrotik|procurve|arubaos|fortigate|switch|router|edgeos|vyos).*")) {
        return "Network device";
      }
      if (d.matches(".*(printer|jetdirect|laserjet|officejet|kyocera|ricoh|brother|xerox|lexmark).*")) return "Printer";
      if (d.matches(".*(\\bups\\b|apc web|smart-ups|powerware).*")) return "UPS";
      return null;
    }
    for (String s : services) {
      String v = s.toLowerCase(Locale.ROOT);
      if (v.matches("_(ipps?|printer|pdl-datastream|uscan|uscans|scanner)\\._tcp") || v.contains("printdevicetype")
          || v.contains(":device:printer")) return "Printer";
      if (v.contains("networkvideotransmitter") || v.matches("_(rtsp|axis-video)\\._tcp")) return "Camera";
      if (v.contains(":device:internetgatewaydevice") || v.contains(":device:wandevice")) return "Router";
    }
    // Then each kind in a fixed order across every service, so the answer doesn't depend on which
    // service was announced first.
    List<String> v = services.stream().map(s -> s.toLowerCase(Locale.ROOT)).toList();
    if (v.stream().anyMatch(s -> s.matches("_(googlecast|airplay|raop|spotify-connect|sonos|androidtvremote2?|amzn-wplay)\\._tcp")
        || s.contains(":device:mediarenderer") || s.contains(":device:mediaserver") || s.contains("dial-multiscreen"))) {
      return "Media device";
    }
    if (v.stream().anyMatch(s -> s.matches("_(hap|homekit|matter|matterc)\\._(tcp|udp)"))) return "Smart home";
    if (v.contains("_apple-mobdev2._tcp")) return "Phone or tablet";
    if (v.stream().anyMatch(s -> s.contains("pub:computer") || s.equals("_workstation._tcp"))) return "Computer";
    if (v.stream().anyMatch(s -> s.matches("_(smb|afpovertcp|adisk|nfs)\\._tcp"))) return "File sharing";
    return null;
  }

  /** The model it names: mDNS md / model / ty / product / am, ONVIF hardware. */
  static String model(Map<String, String> d) {
    for (String k : List.of("md", "model", "ty", "usb_mdl", "am", "onvif-hardware", "product", "os", "sysdescr")) {
      String v = d.get(k);
      if (v != null && !v.isBlank()) return cut(v.replaceAll("^\\((.*)\\)$", "$1"), 120);
    }
    return null;
  }

  /** The name it gives itself: mDNS fn / n, an ONVIF name, else its mDNS instance name. */
  static String name(Map<String, String> d, String instance) {
    for (String k : List.of("fn", "n", "onvif-name")) {
      String v = d.get(k);
      if (v != null && !v.isBlank()) return cut(v, 120);
    }
    return instance == null ? null : cut(instance, 120);
  }

  /**
   * The device-type votes the announcements cast, beside LLDP's: a printer, camera, media device or
   * smart-home device → IOT, a router → ROUTER, a phone → MOBILE, a computer → LAPTOP_DESKTOP (lower:
   * a PC and a server both announce it). File sharing casts none (a NAS, or a PC sharing a folder).
   */
  public static Map<String, List<ClassificationHint>> deviceVotes(List<Announcement> announcements) {
    Map<String, List<ClassificationHint>> out = new LinkedHashMap<>();
    for (Announcement a : announcements) {
      if (a.kind() == null) continue;
      String type;
      int weight = VOTE_WEIGHT;
      switch (a.kind()) {
        case "Printer", "Camera", "Media device", "Smart home", "UPS" -> type = "IOT";
        case "Router", "Network device" -> type = "ROUTER";
        case "Domain controller", "Server" -> type = "SERVER";
        case "Phone or tablet" -> type = "MOBILE";
        case "Computer" -> {
          type = "LAPTOP_DESKTOP";
          weight = VOTE_WEIGHT / 2;
        }
        default -> type = null;
      }
      if (type == null) continue;
      String source = a.protocol() + " announces " + a.kind().toLowerCase(Locale.ROOT)
          + (a.model() != null ? " (" + a.model() + ")" : "");
      // One vote per host and type, the strongest: announcing over three protocols is one claim,
      // and must not add up past what LLDP/CDP weighs.
      List<ClassificationHint> votes = out.computeIfAbsent(a.ip(), k -> new ArrayList<>());
      ClassificationHint was = votes.stream().filter(v -> v.deviceType().equals(type)).findFirst().orElse(null);
      if (was == null) votes.add(new ClassificationHint(source, type, weight));
      else if (weight > was.weight()) votes.set(votes.indexOf(was), new ClassificationHint(source, type, weight));
    }
    return out;
  }

  private static String text(String hex) {
    String h = first(hex);
    if (h == null) return null;
    h = h.replaceAll("[^0-9a-fA-F]", "");
    if (h.isEmpty() || h.length() % 2 != 0) return null;
    byte[] b = new byte[Math.min(h.length() / 2, 16_384)];
    for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(h.substring(2 * i, 2 * i + 2), 16);
    return new String(b, StandardCharsets.UTF_8);
  }

  private static List<String> split(String raw) {
    if (raw == null || raw.isBlank()) return List.of();
    List<String> out = new ArrayList<>();
    for (String s : raw.split(AGGREGATOR)) if (!s.isBlank()) out.add(s.trim());
    return out;
  }

  private static String first(String raw) {
    List<String> s = split(raw);
    return s.isEmpty() ? null : s.get(0);
  }

  private static String decode(String s) {
    try {
      return java.net.URLDecoder.decode(s.replace("+", "%2B"), StandardCharsets.UTF_8);
    } catch (IllegalArgumentException e) {
      return s;
    }
  }

  /** Without control characters: a NUL would make Postgres refuse the whole save. */
  static String clean(String s) {
    return s == null ? null : s.replaceAll("[\\p{Cntrl}]", " ").trim();
  }

  private static String cut(String s, int max) {
    return s == null || s.length() <= max ? s : s.substring(0, max);
  }
}
