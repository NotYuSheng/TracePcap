package com.tracepcap.knowledge.spi;

import com.tracepcap.analysis.spi.CaptureNetworkLookup;
import com.tracepcap.analysis.spi.HostClassificationLookup.HostFacts;
import com.tracepcap.analysis.spi.IpMacObservationLookup;
import com.tracepcap.analysis.spi.OsFingerprintLookup;
import com.tracepcap.analysis.spi.OsFingerprintLookup.OsGuess;
import com.tracepcap.analysis.spi.RoleLabelLookup;
import com.tracepcap.analysis.spi.RoleLabelLookup.RoleLabel;
import com.tracepcap.common.net.MacKind;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * The host facts the app works out beyond its classification (#1665), loaded once per capture
 * and written onto each host's board entity: its OS from TCP fingerprints, whether its MAC is a
 * VM's, a container's or a private one, a router failover's virtual address, a warning that it
 * may be several machines, its network, the analyst's role label, and the MACs that claimed the
 * address. The host card shows the same facts; this puts them where the story and checks read.
 * The chat's host tool writes the same, so the chat and the board never disagree about a host.
 */
public final class HostExtras {

  private final Map<String, OsGuess> os;
  private final Map<String, OsGuess> tools;
  private final List<RoleLabel> roles;
  private final Map<String, String> networkByIp;
  private final Map<String, List<String>> macsByIp;
  private final Map<String, List<com.tracepcap.analysis.spi.LinkAnnouncementLookup.LinkAnnouncement>> announced;
  private final Map<String, List<String>> websitesByClient;

  /** The most websites listed per host, the ones it reached most. */
  static final int WEBSITES_PER_HOST = 10;

  private HostExtras(Map<String, OsGuess> os, Map<String, OsGuess> tools, List<RoleLabel> roles,
      Map<String, String> networkByIp, Map<String, List<String>> macsByIp,
      Map<String, List<com.tracepcap.analysis.spi.LinkAnnouncementLookup.LinkAnnouncement>> announced,
      Map<String, List<String>> websitesByClient) {
    this.announced = announced;
    this.websitesByClient = websitesByClient;
    this.os = os;
    this.tools = tools;
    this.roles = roles;
    this.networkByIp = networkByIp;
    this.macsByIp = macsByIp;
  }

  /** Every host's, for the board: one capture-wide query per source. */
  public static HostExtras load(UUID fileId, OsFingerprintLookup osLookup, RoleLabelLookup roleLookup,
      CaptureNetworkLookup networkLookup, IpMacObservationLookup macLookup,
      com.tracepcap.analysis.spi.LinkAnnouncementLookup announcementLookup,
      com.tracepcap.analysis.spi.ConversationArtifactLookup artifactLookup) {
    return load(fileId, null, osLookup, roleLookup, networkLookup, macLookup, announcementLookup, artifactLookup);
  }

  /**
   * One host's, for the chat's get_host: the same facts from per-host queries, so describing one
   * address doesn't aggregate the whole capture.
   */
  public static HostExtras forHost(UUID fileId, String ip, OsFingerprintLookup osLookup, RoleLabelLookup roleLookup,
      CaptureNetworkLookup networkLookup, IpMacObservationLookup macLookup,
      com.tracepcap.analysis.spi.LinkAnnouncementLookup announcementLookup,
      com.tracepcap.analysis.spi.ConversationArtifactLookup artifactLookup) {
    return load(fileId, ip, osLookup, roleLookup, networkLookup, macLookup, announcementLookup, artifactLookup);
  }

  private static HostExtras load(UUID fileId, String onlyIp, OsFingerprintLookup osLookup, RoleLabelLookup roleLookup,
      CaptureNetworkLookup networkLookup, IpMacObservationLookup macLookup,
      com.tracepcap.analysis.spi.LinkAnnouncementLookup announcementLookup,
      com.tracepcap.analysis.spi.ConversationArtifactLookup artifactLookup) {
    List<OsGuess> guesses = safe(() -> osLookup == null ? List.<OsGuess>of()
        : onlyIp != null ? osLookup.guessesFor(fileId, onlyIp) : osLookup.guessesFor(fileId), List.of());
    List<RoleLabel> roles = safe(() -> roleLookup == null ? List.<RoleLabel>of() : roleLookup.labelsFor(fileId), List.<RoleLabel>of());
    Map<String, String> networks = safe(
        () -> networkLookup == null ? Map.<String, String>of() : CaptureNetworkLookup.networkByIp(networkLookup.networks(fileId)),
        Map.of());
    Map<String, List<String>> macs = new HashMap<>();
    for (var o : safe(() -> macLookup == null ? List.<IpMacObservationLookup.IpMacs>of()
        : onlyIp != null ? macLookup.ipMacObservationsForIp(fileId, onlyIp) : macLookup.ipMacObservations(fileId),
        List.<IpMacObservationLookup.IpMacs>of())) {
      if (o.macs().size() > 1) macs.put(o.ip(), o.macs());
    }
    var announced = safe(() -> announcementLookup == null
        ? Map.<String, List<com.tracepcap.analysis.spi.LinkAnnouncementLookup.LinkAnnouncement>>of()
        : onlyIp != null ? Map.of(onlyIp, announcementLookup.announcementsFor(fileId, onlyIp))
        : announcementLookup.announcementsByIp(fileId),
        Map.<String, List<com.tracepcap.analysis.spi.LinkAnnouncementLookup.LinkAnnouncement>>of());
    // The sites each client reached most, from a query keyed by client (not a site's client sample).
    Map<String, List<String>> websites = safe(() -> artifactLookup == null ? Map.<String, List<String>>of()
        : artifactLookup.websitesByClient(fileId, onlyIp, WEBSITES_PER_HOST), Map.<String, List<String>>of());
    return new HostExtras(OsFingerprintLookup.bestByIp(guesses), OsFingerprintLookup.toolByIp(guesses), roles, networks,
        macs, announced, websites);
  }

  public void addTo(Map<String, Object> attrs, HostFacts host) {
    String ip = host.ip();
    OsGuess g = os.get(ip);
    if (g != null) {
      attrs.put("os", g.label());
      attrs.put("osConfidence", g.confidence());
    }
    OsGuess tool = tools.get(ip);
    if (tool != null) attrs.put("scanTool", tool.label()); // its SYNs matched a tool (Nmap), not an OS
    if (host.mac() != null) {
      MacKind kind = MacKind.of(host.mac());
      if (kind != null && kind != MacKind.HARDWARE) {
        attrs.put("macKind", kind.name());
        String hv = MacKind.hypervisor(host.mac());
        if (hv != null) attrs.put("hypervisor", hv);
      }
    }
    if (host.addressKind() != null && !host.addressKind().isBlank()) attrs.put("addressKind", host.addressKind());
    if (host.identityWarning() != null && !host.identityWarning().isBlank()) {
      attrs.put("identityWarning", host.identityWarning());
    }
    String network = networkByIp.get(ip);
    if (network != null) attrs.put("network", network);
    RoleLabel role = RoleLabelLookup.byHost(roles, List.of(host)).get(ip);
    if (role != null) {
      attrs.put("roleLabel", role.label());
      // Whether it still holds: an AI suggestion nobody confirmed, or one the host has drifted
      // from, must not read as settled.
      attrs.put("roleLabelStatus", role.status());
    }
    List<String> claimed = macsByIp.get(ip);
    if (claimed != null) attrs.put("macsClaimingAddress", claimed);
    addAnnounced(attrs, announced.get(ip));
    // The sites this host reached most (TLS SNI, HTTP Host, DNS answers).
    List<String> sites = websitesByClient.get(ip);
    if (sites != null && !sites.isEmpty()) attrs.put("websitesReached", sites);
  }

  /**
   * What the device said about itself over LLDP or CDP (#1459): its name, platform, software, the
   * switch port, what it is (router, bridge, phone…) and its native VLAN. The device's own claim,
   * nothing checks it, so {@code announcedVia} names the protocol. Spanning-tree BPDUs aren't
   * announcements of this kind.
   */
  private static void addAnnounced(Map<String, Object> attrs,
      List<com.tracepcap.analysis.spi.LinkAnnouncementLookup.LinkAnnouncement> list) {
    if (list == null) return;
    // A management-address match first: a MAC match can land on a host routed behind the device.
    var a = list.stream().filter(x -> !"STP".equalsIgnoreCase(x.protocol()))
        .min(java.util.Comparator.comparingInt(x -> "management-address".equals(x.matchedBy()) ? 0 : 1))
        .orElse(null);
    if (a == null) return;
    attrs.put("announcedVia", a.protocol());
    // How it was tied to this host: "management-address" (the device gave this address) or "mac"
    // (traffic from its MAC; can be wrong for an address beyond a router).
    putIf(attrs, "announcedMatchedBy", a.matchedBy());
    putIf(attrs, "announcedName", a.systemName());
    putIf(attrs, "announcedPlatform", a.platform());
    putIf(attrs, "announcedSoftware", a.software());
    putIf(attrs, "announcedPort", a.portDescription() != null ? a.portDescription() : a.portId());
    if (a.capabilities() != null && !a.capabilities().isEmpty()) attrs.put("announcedCapabilities", a.capabilities());
    if (a.nativeVlan() != null) attrs.put("nativeVlan", a.nativeVlan());
  }

  private static void putIf(Map<String, Object> attrs, String key, String value) {
    if (value != null && !value.isBlank()) attrs.put(key, value);
  }

  /**
   * Every account that signed in on a host with more than one ({@code signedInUsers}), by the
   * host label's rule ({@link com.tracepcap.analysis.spi.WindowsLogonLookup#signedInAccounts}):
   * an account only looked up in the directory isn't one that signed in.
   */
  public static void signedInUsers(
      com.tracepcap.analysis.spi.WindowsLogonLookup logons, UUID fileId, HostFacts host, Map<String, Object> attrs) {
    if (logons == null) return;
    List<String> users = safe(() -> com.tracepcap.analysis.spi.WindowsLogonLookup.signedInAccounts(
        logons.logonsFor(fileId, host.ip()), host.deviceType()), List.<String>of());
    if (users.size() > 1) attrs.put("signedInUsers", users);
  }

  private static <T> T safe(Supplier<T> s, T fallback) {
    try {
      T v = s.get();
      return v == null ? fallback : v;
    } catch (RuntimeException e) {
      return fallback;
    }
  }
}
