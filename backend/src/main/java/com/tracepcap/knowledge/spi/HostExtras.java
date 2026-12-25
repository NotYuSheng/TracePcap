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
  private final Map<String, RoleLabel> rolesByIp;
  private final Map<String, RoleLabel> rolesByMac;
  private final Map<String, String> networkByIp;
  private final Map<String, List<String>> macsByIp;

  private HostExtras(Map<String, OsGuess> os, Map<String, OsGuess> tools, Map<String, RoleLabel> rolesByIp,
      Map<String, RoleLabel> rolesByMac, Map<String, String> networkByIp, Map<String, List<String>> macsByIp) {
    this.os = os;
    this.tools = tools;
    this.rolesByIp = rolesByIp;
    this.rolesByMac = rolesByMac;
    this.networkByIp = networkByIp;
    this.macsByIp = macsByIp;
  }

  public static HostExtras load(UUID fileId, OsFingerprintLookup osLookup, RoleLabelLookup roleLookup,
      CaptureNetworkLookup networkLookup, IpMacObservationLookup macLookup) {
    List<OsGuess> guesses = safe(() -> osLookup == null ? List.<OsGuess>of() : osLookup.guessesFor(fileId), List.of());
    Map<String, RoleLabel> byIp = new HashMap<>();
    Map<String, RoleLabel> byMac = new HashMap<>();
    for (RoleLabel r : safe(() -> roleLookup == null ? List.<RoleLabel>of() : roleLookup.labelsFor(fileId), List.<RoleLabel>of())) {
      if (r.entityKey() == null) continue;
      if ("MAC".equalsIgnoreCase(r.entityType())) byMac.put(r.entityKey().toLowerCase(), r);
      else byIp.put(r.entityKey(), r);
    }
    Map<String, String> networks = safe(
        () -> networkLookup == null ? Map.<String, String>of() : CaptureNetworkLookup.networkByIp(networkLookup.networks(fileId)),
        Map.of());
    Map<String, List<String>> macs = new HashMap<>();
    for (var o : safe(() -> macLookup == null ? List.<IpMacObservationLookup.IpMacs>of() : macLookup.ipMacObservations(fileId),
        List.<IpMacObservationLookup.IpMacs>of())) {
      if (o.macs().size() > 1) macs.put(o.ip(), o.macs());
    }
    return new HostExtras(OsFingerprintLookup.bestByIp(guesses), OsFingerprintLookup.toolByIp(guesses), byIp, byMac, networks, macs);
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
    RoleLabel role = rolesByIp.get(ip);
    if (role == null && host.mac() != null) role = rolesByMac.get(host.mac().toLowerCase());
    if (role != null) {
      attrs.put("roleLabel", role.label());
      // Who gave it and whether it still holds: an AI suggestion nobody confirmed, or one the host
      // has drifted from, must not read as settled.
      attrs.put("roleLabelStatus", role.stale() ? "stale" : role.confirmed() ? "confirmed" : "unconfirmed");
    }
    List<String> claimed = macsByIp.get(ip);
    if (claimed != null) attrs.put("macsClaimingAddress", claimed);
  }

  /**
   * Every account seen signing in on a host that had more than one ({@code signedInUsers}); the
   * primary is already on the host as its signed-in user. Custom-folder candidates aren't counted.
   */
  public static void signedInUsers(
      com.tracepcap.analysis.spi.WindowsLogonLookup logons, UUID fileId, String ip, Map<String, Object> attrs) {
    if (logons == null) return;
    List<String> users = safe(() -> logons.logonsFor(fileId, ip).stream()
        .filter(l -> !l.candidateOnly() && l.username() != null)
        .map(l -> l.username()).distinct().toList(), List.<String>of());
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
