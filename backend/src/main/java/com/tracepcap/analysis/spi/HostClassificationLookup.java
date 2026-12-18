package com.tracepcap.analysis.spi;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Read port for per-file host classifications (#512 slices 5–6b): the scan output downstream stages
 * consume without reaching into {@code analysis}' repositories or entities.
 *
 * <p>Two record shapes, deliberately not merged:
 *
 * <ul>
 *   <li>{@link ClassifiedHost} — the <em>contest</em>. Winner plus runner-up scores, for
 *       adjudication, which needs to know how close second place was rather than just the argmax.
 *   <li>{@link HostFacts} — the <em>description</em>. What we observed about a host, for display
 *       and for building LLM prompt context. Carries no scores: a consumer rendering a MAC address
 *       has no business seeing the tie-break internals.
 * </ul>
 *
 * Keeping them apart is the point — one fat record serving both would hand every consumer fields it
 * must ignore, which is how a port silently becomes a repository again.
 */
public interface HostClassificationLookup {

  /**
   * The hostname sources where the device named itself (#1464): DHCP, mDNS, LLMNR, NBNS and NTLM.
   * Such a name belongs to the network card that sent it, so it can follow the device by MAC.
   * Reverse DNS, certificate and SNI names describe an address or a service and don't.
   */
  java.util.Set<String> SELF_ANNOUNCED_NAME_SOURCES = java.util.Set.of(
      com.tracepcap.analysis.service.HostnameResolverService.SOURCE_DHCP,
      com.tracepcap.analysis.service.HostnameResolverService.SOURCE_MDNS,
      com.tracepcap.analysis.service.HostnameResolverService.SOURCE_LLMNR,
      com.tracepcap.analysis.service.HostnameResolverService.SOURCE_NBNS,
      com.tracepcap.analysis.service.HostnameResolverService.SOURCE_NTLM);


  record ClassifiedHost(
      String ip,
      String deviceType,
      int confidence,
      Integer winnerScore,
      String runnerUpType,
      Integer runnerUpScore,
      List<String> winnerReasons,
      List<String> runnerUpReasons) {

    /**
     * Compact constructor guaranteeing the reason lists are never null — the adjudicator builds
     * candidate maps from them without guarding. Each list is the human-readable "why" behind its
     * type's score, e.g. {@code ["MAC OUI is Cisco (+40)", "listens on 53/udp (+30)"]}.
     */
    public ClassifiedHost {
      winnerReasons = winnerReasons == null ? List.of() : List.copyOf(winnerReasons);
      runnerUpReasons = runnerUpReasons == null ? List.of() : List.copyOf(runnerUpReasons);
    }
  }

  /**
   * Descriptive facts observed about one host in one file.
   *
   * <p>Nullability mirrors the schema rather than being uniform, because consumers building display
   * text or prompt context need to know which fields need a guard:
   *
   * <ul>
   *   <li><b>Never null:</b> {@code ip}, {@code deviceType}, {@code confidence} — all {@code NOT
   *       NULL} columns. A host always classifies as <em>something</em> (worst case {@code UNKNOWN}
   *       at low confidence), so there is no "no device type" state to guard against.
   *   <li><b>Never null, may be empty:</b> {@code serviceRoles} — already split from its stored
   *       comma-joined form, and immutable.
   *   <li><b>Nullable:</b> {@code mac}, {@code manufacturer}, {@code hostname}, {@code
   *       hostnameSource}, {@code loggedInUser}, {@code loggedInUserSource},
   *       {@code loggedInUserRealName}, {@code ttl} — the capture may simply not reveal these.
   * </ul>
   *
   * <p>{@code loggedInUserRealName} is the person's display name from the LDAP person-DN — who the
   * {@code loggedInUser} account <em>is</em> ({@code ccollier} → {@code Clark Collier}) — and is null
   * unless a directory lookup named the account.
   */
  record HostFacts(
      String ip,
      String mac,
      String manufacturer,
      String hostname,
      String hostnameSource,
      String loggedInUser,
      String loggedInUserSource,
      String loggedInUserRealName,
      int loggedInUserCount,
      Integer ttl,
      String deviceType,
      int confidence,
      List<String> serviceRoles,
      List<Integer> ttls,
      String addressKind,
      String identityWarning,
      Reclassified reclassified) {

    /** Without the #925 re-scoring record. */
    public HostFacts(
        String ip,
        String mac,
        String manufacturer,
        String hostname,
        String hostnameSource,
        String loggedInUser,
        String loggedInUserSource,
        String loggedInUserRealName,
        int loggedInUserCount,
        Integer ttl,
        String deviceType,
        int confidence,
        List<String> serviceRoles,
        List<Integer> ttls,
        String addressKind,
        String identityWarning) {
      this(ip, mac, manufacturer, hostname, hostnameSource, loggedInUser, loggedInUserSource,
          loggedInUserRealName, loggedInUserCount, ttl, deviceType, confidence, serviceRoles,
          ttls, addressKind, identityWarning, null);
    }

    /** Without the #918 identity checks; they default to none. */
    public HostFacts(
        String ip,
        String mac,
        String manufacturer,
        String hostname,
        String hostnameSource,
        String loggedInUser,
        String loggedInUserSource,
        String loggedInUserRealName,
        int loggedInUserCount,
        Integer ttl,
        String deviceType,
        int confidence,
        List<String> serviceRoles) {
      this(ip, mac, manufacturer, hostname, hostnameSource, loggedInUser, loggedInUserSource,
          loggedInUserRealName, loggedInUserCount, ttl, deviceType, confidence, serviceRoles,
          List.of(), null, null);
    }
  }

  /**
   * The last time re-scoring detection rules' votes changed this host's machine device type (#925):
   * when, what it was, who ran Re-apply, and which rules' votes changed.
   */
  record Reclassified(java.time.LocalDateTime at, String fromType, String by, String rules) {}

  /** Never contains null elements — the adapter maps each persisted row to a fresh record. */
  List<ClassifiedHost> classifiedHosts(UUID fileId);

  /**
   * One device's stretch on an address that more than one device held (#918 slice 3): its key
   * ({@link DeviceKeys}), and [startsAt, endsAt), null = capture start or end.
   */
  record DeviceSpan(
      String ip, String key, int idx, int of, java.time.LocalDateTime startsAt, java.time.LocalDateTime endsAt,
      java.util.Set<String> networkMacs) {

    public DeviceSpan(String ip, String key, int idx, int of, java.time.LocalDateTime startsAt, java.time.LocalDateTime endsAt) {
      this(ip, key, idx, of, startsAt, endsAt, null);
    }

    /**
     * Whether a flow is this device's: on its network when it's one of several sharing the range
     * (#462), by that side's MAC (unknown counts for the first); else started in its stretch.
     */
    public boolean contains(java.time.LocalDateTime start, String mac) {
      if (networkMacs != null) return mac == null ? idx == 0 : networkMacs.contains(mac.toLowerCase());
      if (start == null) return startsAt == null;
      return (startsAt == null || !start.isBefore(startsAt)) && (endsAt == null || start.isBefore(endsAt));
    }
  }

  /**
   * Every device on every address more than one device held, each classified from its own traffic
   * and keyed by {@link DeviceKeys} (the first device under the bare IP). Empty when no address was
   * reused. What lets identity, labels and evidence be per device rather than per address.
   */
  default List<ClassifiedHost> deviceHosts(UUID fileId) {
    return List.of();
  }

  /** The device {@code key} names, when its address was held by more than one device. */
  default Optional<DeviceSpan> deviceSpan(UUID fileId, String key) {
    return Optional.empty();
  }

  /**
   * The facts for the device {@code key} names: the address's, with the device's own MAC, vendor,
   * hostname, TTL, classification and sign-in. Empty when the address wasn't held by more than one
   * device (use {@link #hostFactsByIp} for it).
   */
  default Optional<HostFacts> deviceFacts(UUID fileId, String key) {
    return Optional.empty();
  }

  /**
   * Every host in the file as devices (#918 slice 4): like {@link #hostFacts}, except that an
   * address more than one device held is replaced by its devices, each keyed by {@link DeviceKeys}
   * with its own MAC, vendor, hostname and type. One entry per device, never per blended address.
   */
  default List<HostFacts> deviceInventory(UUID fileId) {
    return hostFacts(fileId);
  }

  /**
   * Where the device with this MAC is in a file (#918 slice 3): its device key when it was one of
   * several devices on an address, else the IP of the host with that MAC. What a device's label
   * follows from one snapshot to the next, since its address and times change.
   */
  default Optional<String> keyForMac(UUID fileId, String mac) {
    return hostFactsByMac(fileId, mac).map(HostFacts::ip);
  }

  /** Every host in the file, in persistence order. Never contains null elements. */
  List<HostFacts> hostFacts(UUID fileId);

  /**
   * The host holding this IP in this file, if any.
   *
   * <p>A file may legitimately hold more than one row for an IP (two MACs claiming it during an ARP
   * conflict); this returns the first by insertion order, chosen deterministically so repeated
   * reads agree.
   */
  Optional<HostFacts> hostFactsByIp(UUID fileId, String ip);

  /** As {@link #hostFactsByIp}, keyed by MAC. The match is case-insensitive. */
  Optional<HostFacts> hostFactsByMac(UUID fileId, String mac);

  /** Which of {@code ips} the file has a host for, asked in batches without loading hosts. */
  java.util.Set<String> presentIps(UUID fileId, java.util.Collection<String> ips);

  /** Which of {@code macs} (compared lower-case, returned lower-case) the file has a host for. */
  java.util.Set<String> presentMacs(UUID fileId, java.util.Collection<String> macs);

  /**
   * How many hosts the file holds — counted in the database, for callers that want the number rather
   * than the hosts.
   */
  long hostCount(UUID fileId);
}
