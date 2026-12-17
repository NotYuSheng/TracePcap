package com.tracepcap.analysis.service;

import com.tracepcap.analysis.spi.ClassificationHint;
import com.tracepcap.common.net.IpAddress;
import com.tracepcap.common.net.IpLocality;
import com.tracepcap.common.net.MacAddress;
import com.tracepcap.common.net.TsharkFields;
import com.tracepcap.common.time.ServerTime;
import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

/**
 * Network devices naming themselves (#1459): LLDP (802.1AB, with LLDP-MED) and Cisco CDP. Switches,
 * routers, access points and phones send one every 30–60 s with their name, model and software, the
 * port they send it from, a management address, the native VLAN and what they are (bridge, router,
 * access point, phone).
 *
 * <p>The frames are link-local multicast, which switches don't forward, so they're in a capture
 * taken on a SPAN port, a trunk or the device's own link. <b>REPORTED</b>: the device says this
 * about itself, and nothing checks it.
 *
 * <p>An announcement belongs to the host at its management address. Without one, it belongs to the
 * addresses whose traffic came from the MAC that sent it (a switch sends from a port's MAC, which
 * may differ from the one its own IP traffic uses, so that match can miss). Reads only the capture,
 * so it runs in the tool stage with no database connection. Never throws.
 */
@Slf4j
@Service
public class LinkAnnouncementResolverService {

  public static final String LLDP = "LLDP";
  public static final String CDP = "CDP";
  /** A spanning-tree BPDU (STP, RSTP or MSTP; #1463): a bridge, and the root it agrees on. */
  public static final String STP = "STP";

  /** What a device says it is, in one vocabulary for both protocols. */
  public static final String CAP_ROUTER = "router";
  public static final String CAP_BRIDGE = "bridge";
  public static final String CAP_ACCESS_POINT = "access-point";
  public static final String CAP_PHONE = "phone";
  public static final String CAP_REPEATER = "repeater";
  public static final String CAP_CABLE_MODEM = "cable-modem";
  public static final String CAP_STATION = "station-only";

  /** How the host an announcement belongs to was found. */
  public static final String MATCHED_BY_MANAGEMENT = "management-address";
  public static final String MATCHED_BY_MAC = "mac";

  private static final int TEXT_MAX = 1000;
  private static final int NAME_MAX = 255;

  /**
   * One device's announcements over the capture, merged: the latest value of each field, since a
   * device re-sends the same thing and a change (a new firmware) is the newer one.
   *
   * @param mac the MAC that sent them
   * @param managementAddresses the addresses it gave for managing it, host addresses only
   * @param capabilities what it says it is ({@code CAP_*}); for LLDP the enabled ones
   * @param nativeVlan for STP, the VLAN the BPDU is for (per-VLAN spanning tree), else null
   * @param stpRoot for STP, the root bridge it names, as {@code priority/extension/MAC}
   *     ({@code 32768/1/00:1a:2b:3c:4d:5e}); null for LLDP and CDP
   */
  public record Announcement(
      String protocol,
      String mac,
      String chassisId,
      String systemName,
      String description,
      String platform,
      String software,
      String portId,
      String portDescription,
      List<String> managementAddresses,
      Integer nativeVlan,
      Set<String> capabilities,
      LocalDateTime firstSeen,
      LocalDateTime lastSeen,
      int count,
      String stpRoot) {

    /** An LLDP or CDP announcement: no spanning-tree root. */
    public Announcement(
        String protocol, String mac, String chassisId, String systemName, String description,
        String platform, String software, String portId, String portDescription,
        List<String> managementAddresses, Integer nativeVlan, Set<String> capabilities,
        LocalDateTime firstSeen, LocalDateTime lastSeen, int count) {
      this(protocol, mac, chassisId, systemName, description, platform, software, portId,
          portDescription, managementAddresses, nativeVlan, capabilities, firstSeen, lastSeen, count, null);
    }
  }

  /** An announcement placed on a host, and how. */
  public record Placed(String ip, String matchedBy, Announcement announcement) {}

  /** The row layout {@link #parseRow} reads. */
  static final String[] FIELDS = {
    "eth.src", // 0
    "frame.time_epoch", // 1
    "lldp.tlv.system.name", // 2
    "cdp.deviceid", // 3
    "lldp.tlv.system.desc", // 4
    "cdp.platform", // 5
    "cdp.software_version", // 6
    "lldp.port.id", // 7
    "cdp.portid", // 8
    "lldp.port.desc", // 9
    "lldp.mgn.addr.ip4", // 10
    "lldp.mgn.addr.ip6", // 11
    "cdp.nrgyz.ip_address", // 12: CDP's Addresses TLV, named for EnergyWise by the dissector
    "cdp.nrgyz.ipv6_address", // 13
    "cdp.native_vlan", // 14
    "lldp.ieee.802_1.port_vlan.id", // 15
    "lldp.chassis.id.mac", // 16
    "lldp.tlv.enable_system_cap.router", // 17
    "lldp.tlv.enable_system_cap.bridge", // 18
    "lldp.tlv.enable_system_cap.wlan_access_pt", // 19
    "lldp.tlv.enable_system_cap.telephone", // 20
    "lldp.tlv.enable_system_cap.repeater", // 21
    "lldp.tlv.enable_system_cap.docsis_cable_device", // 22
    "lldp.tlv.enable_system_cap.station_only", // 23
    "cdp.capabilities.router", // 24
    "cdp.capabilities.switch", // 25
    "cdp.capabilities.trans_bridge", // 26
    "cdp.capabilities.voip_phone", // 27
    "cdp.capabilities.repeater", // 28
    "_ws.col.Protocol", // 29
    // Spanning tree (#1463), 30-38: the root bridge, the sending bridge, its port, the VLAN of a
    // per-VLAN BPDU, and the cost to the root.
    "stp.root.prio", // 30
    "stp.root.ext", // 31
    "stp.root.hw", // 32
    "stp.bridge.prio", // 33
    "stp.bridge.ext", // 34
    "stp.bridge.hw", // 35
    "stp.port", // 36
    "stp.pvst.origvlan", // 37
    "stp.root.cost", // 38
  };

  // Descriptions hold commas and pipes, so fields and repeats are split on control characters.
  static final String SEPARATOR = "\u001f";
  static final String AGGREGATOR = "\u001e";

  public List<Announcement> resolve(File pcapFile) {
    Map<String, Builder> byDevice = new LinkedHashMap<>();
    ProcessBuilder pb =
        new ProcessBuilder(
            TsharkFields.command(
                FIELDS,
                "tshark",
                "-r",
                pcapFile.getAbsolutePath(),
                "-Y",
                "lldp || cdp || stp",
                "-T",
                "fields",
                "-E",
                "separator=" + SEPARATOR,
                "-E",
                "occurrence=a",
                "-E",
                "aggregator=" + AGGREGATOR));
    pb.redirectErrorStream(false);

    Process process = null;
    ExecutorService ioExecutor = null;
    try {
      process = pb.start();
      final Process proc = process;
      Thread stderrThread =
          new Thread(
              () -> {
                try (BufferedReader err =
                    new BufferedReader(new InputStreamReader(proc.getErrorStream(), StandardCharsets.UTF_8))) {
                  while (err.readLine() != null) {
                    // discard
                  }
                } catch (Exception ignored) {
                  // best-effort
                }
              });
      stderrThread.setDaemon(true);
      stderrThread.start();

      ioExecutor = Executors.newSingleThreadExecutor();
      Future<?> stdoutTask =
          ioExecutor.submit(
              () -> {
                try (BufferedReader reader =
                    new BufferedReader(new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                  String line;
                  while ((line = reader.readLine()) != null) {
                    synchronized (byDevice) {
                      parseRow(line.split(SEPARATOR, -1), byDevice);
                    }
                  }
                } catch (Exception ignored) {
                  // best-effort
                }
              });

      if (!process.waitFor(2, TimeUnit.MINUTES)) {
        log.warn("LLDP/CDP resolution timed out; returning partial results");
      } else {
        try {
          stdoutTask.get(5, TimeUnit.SECONDS);
        } catch (Exception ignored) {
          // best-effort
        }
      }
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    } catch (Exception e) {
      log.warn("LLDP/CDP resolution failed: {}", e.getMessage());
    } finally {
      if (process != null) process.destroyForcibly();
      if (ioExecutor != null) ioExecutor.shutdownNow();
    }

    List<Announcement> out;
    synchronized (byDevice) {
      out = byDevice.values().stream().map(Builder::build).toList();
    }
    if (!out.isEmpty()) {
      log.info(
          "Found {} link-layer announcer(s) (LLDP, CDP, STP): {}",
          out.size(),
          out.stream().limit(5).map(a -> a.systemName() == null ? a.mac() : a.systemName()).toList());
    }
    return out;
  }

  /** Folds one tshark row into the device it came from. Package-private for tests. */
  static void parseRow(String[] f, Map<String, Builder> byDevice) {
    if (f.length < FIELDS.length) return;
    String mac = MacAddress.normalise(first(f[0]));
    if (mac == null) return;
    if (first(f[32]) != null) {
      spanningTree(f, mac, byDevice);
      return;
    }
    // A frame dissected as both is CDP's (it carries no LLDP TLVs); the column says which.
    String protocol = first(f[29]) != null && first(f[29]).toUpperCase().contains("CDP") ? CDP : LLDP;
    if (protocol.equals(LLDP) && first(f[2]) == null && first(f[16]) == null && first(f[7]) == null) {
      return; // not an LLDP frame tshark could read
    }
    Builder b = byDevice.computeIfAbsent(protocol + "|" + mac, k -> new Builder(protocol, mac));
    b.count++;
    LocalDateTime at = time(first(f[1]));
    if (at != null) {
      if (b.firstSeen == null || at.isBefore(b.firstSeen)) b.firstSeen = at;
      if (b.lastSeen == null || !at.isBefore(b.lastSeen)) b.lastSeen = at;
    }
    if (protocol.equals(CDP)) {
      b.systemName = latest(b.systemName, clip(first(f[3]), NAME_MAX));
      b.platform = latest(b.platform, clip(first(f[5]), NAME_MAX));
      b.software = latest(b.software, clip(first(f[6]), TEXT_MAX));
      b.portId = latest(b.portId, clip(first(f[8]), NAME_MAX));
      addAddresses(b, f[12]);
      addAddresses(b, f[13]);
      b.nativeVlan = latestVlan(b.nativeVlan, first(f[14]));
      Set<String> caps = new TreeSet<>();
      if (TsharkFields.isTrue(first(f[24]))) caps.add(CAP_ROUTER);
      if (TsharkFields.isTrue(first(f[25])) || TsharkFields.isTrue(first(f[26]))) caps.add(CAP_BRIDGE);
      if (TsharkFields.isTrue(first(f[27]))) caps.add(CAP_PHONE);
      if (TsharkFields.isTrue(first(f[28]))) caps.add(CAP_REPEATER);
      // Present whenever the Capabilities TLV is, even with no flag we map (host, IGMP).
      if (first(f[24]) != null) b.capabilities = caps;
    } else {
      b.systemName = latest(b.systemName, clip(first(f[2]), NAME_MAX));
      b.description = latest(b.description, clip(first(f[4]), TEXT_MAX));
      b.portId = latest(b.portId, clip(first(f[7]), NAME_MAX));
      b.portDescription = latest(b.portDescription, clip(first(f[9]), NAME_MAX));
      b.chassisId = latest(b.chassisId, MacAddress.normalise(first(f[16])));
      addAddresses(b, f[10]);
      addAddresses(b, f[11]);
      b.nativeVlan = latestVlan(b.nativeVlan, first(f[15]));
      Set<String> caps = new TreeSet<>();
      if (TsharkFields.isTrue(first(f[17]))) caps.add(CAP_ROUTER);
      if (TsharkFields.isTrue(first(f[18]))) caps.add(CAP_BRIDGE);
      if (TsharkFields.isTrue(first(f[19]))) caps.add(CAP_ACCESS_POINT);
      if (TsharkFields.isTrue(first(f[20]))) caps.add(CAP_PHONE);
      if (TsharkFields.isTrue(first(f[21]))) caps.add(CAP_REPEATER);
      if (TsharkFields.isTrue(first(f[22]))) caps.add(CAP_CABLE_MODEM);
      if (TsharkFields.isTrue(first(f[23]))) caps.add(CAP_STATION);
      // The capabilities TLV is optional: a frame without it leaves the last one standing.
      if (first(f[18]) != null || first(f[23]) != null) b.capabilities = caps;
    }
  }

  /**
   * A spanning-tree BPDU (#1463): the bridge that sent it, and the root bridge it names. Bridges
   * keep sending them every couple of seconds, all naming the root they agree on, so the root is a
   * fact about the whole segment: the switch everything else defers to. Per-VLAN spanning tree
   * sends one per VLAN, each with its own root, so a bridge is kept per VLAN.
   */
  static void spanningTree(String[] f, String mac, Map<String, Builder> byDevice) {
    String root = bridgeId(first(f[30]), first(f[31]), first(f[32]));
    if (root == null) return;
    Integer vlan = TsharkFields.vlanId(first(f[37]));
    if (vlan == null) {
      Integer ext = TsharkFields.vlanId(first(f[31]));
      if (ext != null && ext > 0) vlan = ext; // the extended system ID carries the VLAN
    }
    Builder b = byDevice.computeIfAbsent(STP + "|" + mac + "|" + vlan, k -> new Builder(STP, mac));
    b.count++;
    LocalDateTime at = time(first(f[1]));
    if (at != null) {
      if (b.firstSeen == null || at.isBefore(b.firstSeen)) b.firstSeen = at;
      if (b.lastSeen == null || !at.isBefore(b.lastSeen)) b.lastSeen = at;
    }
    String bridge = bridgeId(first(f[33]), first(f[34]), first(f[35]));
    String bridgeMac = MacAddress.normalise(first(f[35]));
    b.chassisId = latest(b.chassisId, bridgeMac);
    b.portId = latest(b.portId, clip(first(f[36]), NAME_MAX));
    b.nativeVlan = vlan;
    b.stpRoot = root;
    b.capabilities = Set.of(CAP_BRIDGE);
    String variant = first(f[29]) == null ? STP : clip(first(f[29]), 8);
    String cost = first(f[38]);
    String rootMac = MacAddress.normalise(first(f[32]));
    boolean isRoot = rootMac != null && rootMac.equals(bridgeMac);
    b.description = clip(variant + (vlan == null ? "" : " VLAN " + vlan) + ": "
        + (isRoot ? "this bridge (" + bridge + ") is the root" : "root bridge " + root
            + (cost == null ? "" : ", root path cost " + cost) + (bridge == null ? "" : ", this bridge " + bridge)),
        TEXT_MAX);
  }

  /** A bridge ID as Wireshark shows it: priority / system ID extension / MAC. */
  static String bridgeId(String priority, String extension, String mac) {
    String m = MacAddress.normalise(mac);
    if (m == null) return null;
    return (priority == null ? "?" : priority) + "/" + (extension == null ? "0" : extension) + "/" + m;
  }

  /**
   * Places each announcement on a host: its management addresses that are hosts in the capture,
   * or, with none of those, the addresses whose traffic came from the MAC that sent it (or the
   * chassis MAC it names).
   *
   * @param hosts the capture's host addresses; MAC-only nodes (a device's non-IP traffic) are
   *     skipped, so a device is named on its IP host the same way whichever way it was matched
   * @param macsByIp the MAC each address's traffic came from
   * @param locality what's inside the network: the MAC match is kept to those addresses, since an
   *     address beyond a router is seen with the router's MAC and isn't the router
   */
  public static List<Placed> place(
      Collection<Announcement> announcements, Set<String> hosts, Map<String, String> macsByIp,
      com.tracepcap.common.net.LocalityRules locality) {
    Map<String, Set<String>> ipsByMac = new LinkedHashMap<>();
    macsByIp.forEach(
        (ip, mac) -> {
          String m = MacAddress.normalise(mac);
          if (m != null) ipsByMac.computeIfAbsent(m, k -> new TreeSet<>()).add(ip);
        });
    List<Placed> out = new ArrayList<>();
    Set<String> ipHosts = new java.util.HashSet<>();
    for (String h : hosts) {
      if (IpAddress.parse(h).map(IpAddress::isHost).orElse(false)) ipHosts.add(h);
    }
    for (Announcement a : announcements) {
      List<String> managed = a.managementAddresses().stream().filter(ipHosts::contains).toList();
      if (!managed.isEmpty()) {
        managed.forEach(ip -> out.add(new Placed(ip, MATCHED_BY_MANAGEMENT, a)));
        continue;
      }
      Set<String> byMac = new TreeSet<>(ipsByMac.getOrDefault(a.mac(), Set.of()));
      if (a.chassisId() != null) byMac.addAll(ipsByMac.getOrDefault(a.chassisId(), Set.of()));
      byMac.removeIf(ip -> !ipHosts.contains(ip) || !locality.isLocal(ip));
      if (byMac.isEmpty()) {
        out.add(new Placed(null, null, a)); // kept: it was on the wire, even if no host is it
      } else {
        byMac.forEach(ip -> out.add(new Placed(ip, MATCHED_BY_MAC, a)));
      }
    }
    return out;
  }

  /** An announcement as it was stored, for re-classifying a reused address. */
  public static Announcement of(com.tracepcap.analysis.entity.LinkAnnouncementEntity e) {
    return new Announcement(
        e.getProtocol(), e.getMac(), e.getChassisId(), e.getSystemName(), e.getDescription(),
        e.getPlatform(), e.getSoftware(), e.getPortId(), e.getPortDescription(),
        e.getManagementAddresses() == null ? List.of() : List.of(e.getManagementAddresses().split(",")),
        e.getNativeVlan(),
        e.getCapabilities() == null
            ? Set.of()
            : java.util.Collections.unmodifiableSet(new TreeSet<>(List.of(e.getCapabilities().split(",")))),
        e.getFirstSeen(), e.getLastSeen(), e.getSeenCount(), e.getStpRoot());
  }

  /** The hostname claims the placed announcements make: the device's own configured name. */
  public static List<HostnameResolverService.Claim> hostnameClaims(Collection<Placed> placed) {
    Set<HostnameResolverService.Claim> out = new LinkedHashSet<>();
    for (Placed p : placed) {
      // The checks every name source passes: an address, a MAC, localhost or free text ("Lobby AP
      // 2nd floor", a default left unset) names no host.
      String name = HostnameResolverService.nameForOneHost(p.announcement().systemName());
      if (p.ip() == null || name == null) continue;
      String source =
          CDP.equals(p.announcement().protocol())
              ? HostnameResolverService.SOURCE_CDP
              : HostnameResolverService.SOURCE_LLDP;
      out.add(new HostnameResolverService.Claim(p.ip(), name, source));
    }
    return new ArrayList<>(out);
  }

  /**
   * The device-type votes the placed announcements cast (#1459). A phone says phone (it also
   * bridges the PC port behind it, which mustn't make it a switch); a router, switch, access point,
   * repeater or cable modem is network infrastructure, ROUTER here; a station says nothing.
   * <b>REPORTED</b> and spoofable, so it's a strong vote, not an override: weighted above the MAC
   * vendor's guess, since the device states what it is rather than who made it.
   */
  public static Map<String, List<ClassificationHint>> deviceVotes(Collection<Placed> placed) {
    Map<String, List<ClassificationHint>> out = new LinkedHashMap<>();
    for (Placed p : placed) {
      if (p.ip() == null) continue;
      String type = deviceType(p.announcement().capabilities());
      if (type == null) continue;
      Announcement a = p.announcement();
      // lldpd on a Linux server sets Bridge for a docker0 or virbr0 bridge and Router when IP
      // forwarding is on (Docker turns it on), so from a Linux host those flags weigh little.
      boolean linuxHost = ROUTER.equals(type) && isLinux(a.description());
      // A spanning-tree BPDU says a bridge is here, but a Linux bridge (Docker, libvirt) with STP on
      // sends them too: weighed like the MAC vendor's guess, not like a device naming itself.
      int weight = linuxHost ? LINUX_FLAGS_WEIGHT : STP.equals(a.protocol()) ? STP_VOTE_WEIGHT : VOTE_WEIGHT;
      String says = String.join(", ", a.capabilities());
      String source =
          a.protocol() + (a.systemName() == null ? "" : " \"" + a.systemName() + "\"") + " announces " + says
              + (linuxHost ? " (a Linux host's bridge/forwarding flags, weighed low)" : "");
      List<ClassificationHint> votes = out.computeIfAbsent(p.ip(), k -> new ArrayList<>());
      if (votes.stream().noneMatch(v -> v.source().equals(source))) {
        votes.add(new ClassificationHint(source, type, weight));
      }
    }
    return out;
  }

  /** The weight of an announcement's vote: above the MAC vendor's +40. */
  public static final int VOTE_WEIGHT = 60;

  /** A host sending spanning-tree BPDUs: a bridge, but possibly a Linux host's (#1463). */
  public static final int STP_VOTE_WEIGHT = 40;

  /** A Linux host's bridge or router flags: below the MAC vendor's guess. */
  public static final int LINUX_FLAGS_WEIGHT = 20;

  /** A general-purpose Linux host's description, not a Linux-based network OS's. */
  static boolean isLinux(String description) {
    if (description == null) return false;
    String d = description.toLowerCase(java.util.Locale.ROOT);
    if (!d.contains("linux")) return false;
    // Network operating systems built on Linux describe themselves as such.
    return !(d.contains("cumulus") || d.contains("sonic") || d.contains("openwrt") || d.contains("routeros")
        || d.contains("vyos") || d.contains("edgeos"));
  }

  // The classifier's device types (hostclassification's DeviceTypes, which analysis can't import).
  static final String ROUTER = "ROUTER";
  static final String IOT = "IOT";

  static String deviceType(Set<String> capabilities) {
    if (capabilities.contains(CAP_PHONE)) return IOT;
    // An end host that also sets other flags is telling us it's an end host.
    if (capabilities.contains(CAP_STATION)) return null;
    for (String c : List.of(CAP_ROUTER, CAP_BRIDGE, CAP_ACCESS_POINT, CAP_REPEATER, CAP_CABLE_MODEM)) {
      if (capabilities.contains(c)) return ROUTER;
    }
    return null;
  }

  private static void addAddresses(Builder b, String field) {
    if (field == null || field.isBlank()) return;
    for (String part : field.split(AGGREGATOR)) {
      String ip = part.trim();
      if (IpLocality.isHostAddress(ip)) b.managementAddresses.add(ip);
    }
  }

  private static Integer latestVlan(Integer current, String field) {
    Integer v = TsharkFields.vlanId(field);
    return v != null ? v : current;
  }

  private static String latest(String current, String next) {
    return next != null ? next : current;
  }

  /** The first of a field's repeats, or null when empty. */
  private static String first(String field) {
    if (field == null) return null;
    int i = field.indexOf(AGGREGATOR);
    String v = (i < 0 ? field : field.substring(0, i)).trim();
    return v.isEmpty() ? null : v;
  }

  private static String clip(String s, int max) {
    if (s == null) return null;
    // Control characters a device put in its own text (CDP's software version has newlines).
    String clean = s.replaceAll("\\\\[rn]", " ").replaceAll("\\p{Cntrl}", " ").replaceAll("\\s+", " ").trim();
    if (clean.isEmpty()) return null;
    return clean.length() > max ? clean.substring(0, max) : clean;
  }

  private static LocalDateTime time(String epoch) {
    if (epoch == null) return null;
    try {
      return ServerTime.ofEpochSeconds(Double.parseDouble(epoch));
    } catch (NumberFormatException e) {
      return null;
    }
  }

  /** One device's announcements as they're folded in. Package-private for tests. */
  static final class Builder {
    final String protocol;
    final String mac;
    String chassisId;
    String systemName;
    String description;
    String platform;
    String software;
    String portId;
    String portDescription;
    final Set<String> managementAddresses = new LinkedHashSet<>();
    Integer nativeVlan;
    Set<String> capabilities = Set.of();
    LocalDateTime firstSeen;
    LocalDateTime lastSeen;
    int count;
    String stpRoot;

    Builder(String protocol, String mac) {
      this.protocol = protocol;
      this.mac = mac;
    }

    Announcement build() {
      return new Announcement(
          protocol, mac, chassisId, systemName, description, platform, software, portId,
          portDescription, List.copyOf(managementAddresses), nativeVlan,
          java.util.Collections.unmodifiableSet(new TreeSet<>(capabilities)),
          firstSeen, lastSeen, count, stpRoot);
    }
  }
}
