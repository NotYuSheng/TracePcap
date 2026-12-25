package com.tracepcap.monitor.service;

import com.tracepcap.common.net.LocalityPolicy;
import com.tracepcap.common.net.LocalityRules;
import com.tracepcap.common.net.MacAddress;
import com.tracepcap.analysis.spi.ConversationLookup;
import com.tracepcap.analysis.spi.ConversationLookup.ConversationFacts;
import com.tracepcap.analysis.spi.ConversationLookup.Facet;
import com.tracepcap.analysis.spi.GeoOrgLookup;
import com.tracepcap.analysis.spi.GeoOrgLookup.IpAttribution;
import com.tracepcap.analysis.spi.HostClassificationLookup;
import com.tracepcap.analysis.spi.HostClassificationLookup.HostFacts;
import com.tracepcap.monitor.spi.LabelStalenessCheck;
import com.tracepcap.monitor.spi.SnapshotRevalidationHook;
import com.tracepcap.policy.entity.CustomPrivateRangeEntity;
import com.tracepcap.policy.entity.IpClassification;
import com.tracepcap.policy.service.CustomPrivateRangeService;
import com.tracepcap.monitor.entity.BaselineDefinitionEntity;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity.ChangeType;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity.EntityType;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity.Severity;
import com.tracepcap.monitor.entity.NetworkSnapshotEntity;
import com.tracepcap.monitor.entity.SnapshotSubnetOverrideEntity;
import com.tracepcap.monitor.repository.BaselineDefinitionRepository;
import com.tracepcap.monitor.repository.NetworkChangeEventRepository;
import com.tracepcap.monitor.repository.NetworkSnapshotRepository;
import com.tracepcap.monitor.repository.SnapshotSubnetOverrideRepository;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Compares two network snapshots and emits NetworkChangeEventEntity records for each detected
 * change. Handles all four signal types: device MAC presence, IP↔MAC binding drift, ISP/ASN
 * changes, and VPN/protocol/application drift.
 */
@Slf4j
@Service
@RequiredArgsConstructor
@Transactional
public class ChangeDetectionService {


  // 172.16.0.0/12 covers 172.16.x.x – 172.31.x.x (second octet 16–31)

  private final HostClassificationLookup hostClassificationLookup;
  private final ConversationLookup conversationLookup;
  private final GeoOrgLookup geoOrgLookup;
  private final NetworkChangeEventRepository changeEventRepository;
  private final BaselineDefinitionRepository baselineDefinitionRepository;
  private final LocalityPolicy localityPolicy;
  private final CustomPrivateRangeService customPrivateRangeService;
  private final SnapshotSubnetOverrideRepository snapshotSubnetOverrideRepository;
  private final LabelStalenessCheck labelStalenessCheck;
  private final NetworkSnapshotRepository snapshotRepository;
  private final List<SnapshotRevalidationHook> revalidationHooks;
  private final SubnetOverrideCarryForwardService subnetOverrideCarryForwardService;
  /** Each host's OS from its TCP handshakes (#1487); null in tests that don't need it. */
  private final com.tracepcap.analysis.spi.OsFingerprintLookup osFingerprints;
  /** The capture's spanning-tree bridges (#1463); null in tests that don't need it. */
  private final com.tracepcap.analysis.spi.LinkAnnouncementLookup linkAnnouncements;
  /** The capture's routing hellos (#1463); null in tests that don't need it. */
  private final com.tracepcap.analysis.spi.ServiceAnnouncementLookup serviceAnnouncements;

  /**
   * Compare two consecutive snapshots and persist NetworkChangeEventEntity records. fromSnapshot
   * may be null when the first snapshot is compared against a manual baseline with no prior PCAP.
   */
  public List<NetworkChangeEventEntity> detectChanges(
      NetworkSnapshotEntity fromSnapshot, NetworkSnapshotEntity toSnapshot) {

    UUID fromFileId = fromSnapshot != null ? fromSnapshot.getFile().getId() : null;
    UUID toFileId = toSnapshot.getFile().getId();

    List<NetworkChangeEventEntity> events = new ArrayList<>();
    events.addAll(detectMacChanges(fromFileId, toFileId, fromSnapshot, toSnapshot));
    events.addAll(detectOsChanges(fromFileId, toFileId, fromSnapshot, toSnapshot));
    events.addAll(detectInfrastructureChanges(fromFileId, toFileId, fromSnapshot, toSnapshot));
    events.addAll(detectIpMacDrift(fromFileId, toFileId, fromSnapshot, toSnapshot));
    events.addAll(detectIspAsnChanges(fromFileId, toFileId, fromSnapshot, toSnapshot));
    events.addAll(detectProtocolAppDrift(fromFileId, toFileId, fromSnapshot, toSnapshot));
    events.addAll(detectSecurityDrift(fromFileId, toFileId, fromSnapshot, toSnapshot));
    events.addAll(detectStaleLabels(toFileId, fromSnapshot, toSnapshot));
    events.addAll(detectBaselineDeviations(toFileId, fromSnapshot, toSnapshot));

    // Carry subnet labels forward onto this snapshot (inherited overrides), mirroring node roles.
    subnetOverrideCarryForwardService.carryForward(
        fromSnapshot != null ? fromSnapshot.getId() : null, toSnapshot.getId());

    // Feature-module baselines (subnet compositions today) re-validate against this snapshot
    // through the SnapshotRevalidationHook port — implementors depend on monitor, not vice versa.
    // Revalidation is advisory; snapshot ingestion is core. The catch enforces the port's
    // degrade-gracefully contract at the seam rather than trusting implementors' discipline.
    // Caveat: a hook that joins this transaction and throws through its own @Transactional proxy
    // has already marked the tx rollback-only — the catch keeps detection's control flow (and the
    // log readable) but cannot un-doom the commit in that case.
    for (SnapshotRevalidationHook hook : revalidationHooks) {
      try {
        hook.revalidate(toSnapshot.getNetwork().getId());
      } catch (Exception e) {
        log.error(
            "Revalidation hook {} failed for network {}: {}",
            hook.getClass().getSimpleName(),
            toSnapshot.getNetwork().getId(),
            e.getMessage(),
            e);
      }
    }

    // ATT&CK techniques new to the network (#1482) are not made here: SnapshotTechniqueJobs
    // reconciles them after the snapshot change commits.
    return changeEventRepository.saveAll(events);
  }

  // ── Signal 5: Manual label staleness (#369) ─────────────────────────────────

  private List<NetworkChangeEventEntity> detectStaleLabels(
      UUID toFileId, NetworkSnapshotEntity fromSnapshot, NetworkSnapshotEntity toSnapshot) {

    UUID fromFileId = fromSnapshot != null ? fromSnapshot.getFile().getId() : null;
    List<NetworkChangeEventEntity> events = new ArrayList<>();
    for (LabelStalenessCheck.Drift drift : labelStalenessCheck.carryForwardAndValidate(fromFileId, toFileId)) {
      Map<String, Object> newValue = new HashMap<>();
      newValue.put("entityType", drift.entityType());
      newValue.put("roleLabel", orEmpty(drift.roleLabel()));
      newValue.put("changes", drift.changedFields());
      events.add(
          buildEvent(
              toSnapshot.getNetwork().getId(),
              fromSnapshot,
              toSnapshot,
              ChangeType.LABEL_STALE,
              EntityType.NODE_ROLE,
              drift.entityKey(),
              null,
              newValue,
              Severity.WARNING));
    }
    return events;
  }

  // ── Signal 7: declared baseline vs observed inventory ───────────────────────

  /**
   * Compares the snapshot against the operator's declared baseline (#650).
   *
   * <p>Every other detector compares snapshot N against N-1, which answers "what changed". This
   * answers a different question — "does reality match what was declared" — and it is the reason
   * the baseline panel exists. Until this ran, definitions were stored, displayed back, and never
   * checked: an operator who baselined a gateway saw no alerts and reasonably read that as
   * "nothing wrong", when nothing had ever been compared.
   *
   * <p>Two cases are emitted, both unambiguous:
   *
   * <ul>
   *   <li><b>Absent</b> — a declared entity does not appear in this snapshot. A baselined gateway
   *       that stops answering is the case this exists for.
   *   <li><b>Mismatch</b> — a declared entity is present but bound to a different value. An
   *       IP↔MAC binding that contradicts the declaration is the highest-signal event here,
   *       because that is what ARP spoofing looks like.
   * </ul>
   *
   * <p>Deliberately <b>not</b> emitted: "present but not declared". That requires deciding whether
   * a baseline is an allowlist (undeclared device ⇒ alert) or an expectation list (only absences
   * and contradictions matter), and the answer may differ per entry type — GATEWAY is naturally
   * exhaustive, APP is not. Guessing would either flood the review queue on a busy network or
   * silently permit rogue devices, so it is left to an explicit decision.
   *
   * <p>PROTOCOL, APP and VPN_FINGERPRINT declarations are accepted by the UI but not evaluated
   * here: those are drift signals already covered by detectProtocolAppDrift against the previous
   * snapshot, and baselining them raises the same allowlist question.
   */
  private List<NetworkChangeEventEntity> detectBaselineDeviations(
      UUID toFileId, NetworkSnapshotEntity fromSnapshot, NetworkSnapshotEntity toSnapshot) {

    UUID networkId = toSnapshot.getNetwork().getId();
    List<BaselineDefinitionEntity> definitions =
        baselineDefinitionRepository.findByNetworkIdOrderByCreatedAtAsc(networkId);
    if (definitions.isEmpty()) return List.of();

    // Normalise both sides. Captures and the operator's typing disagree on both casing and
    // separator style, and comparing them as-is reports a baselined device as absent from every
    // snapshot it is actually in.
    Map<String, HostFacts> byMac = normaliseKeys(macMap(toFileId));
    Map<String, String> macToIp = normaliseKeys(macToIpMap(toFileId));
    // Every observed IP, not just those from macToIp: that map drops hosts with no MAC, and a
    // gateway seen by IP alone would otherwise be reported missing from a snapshot it is in.
    Set<String> seenIps =
        hostClassificationLookup.hostFacts(toFileId).stream()
            .map(HostFacts::ip)
            .filter(ip -> ip != null && !ip.isBlank())
            .map(String::trim)
            .collect(Collectors.toCollection(HashSet::new));

    List<NetworkChangeEventEntity> events = new ArrayList<>();
    for (BaselineDefinitionEntity def : definitions) {
      String key = def.getEntityKey() == null ? "" : def.getEntityKey().trim();
      if (key.isEmpty()) continue;

      switch (def.getEntryType()) {
        case DEVICE, IP_MAC_BINDING -> {
          // Keyed by MAC; spelling varies between captures and the UI, so compare canonically.
          String mac = MacAddress.normalise(key);
          HostFacts observed = byMac.get(mac);
          if (observed == null) {
            events.add(
                baselineEvent(
                    networkId, fromSnapshot, toSnapshot, ChangeType.BASELINE_MISSING,
                    EntityType.DEVICE, key, def,
                    Map.of("expected", orEmpty(def.getEntityValue()))));
          } else if (contradicts(def.getEntityValue(), macToIp.get(mac))) {
            events.add(
                baselineEvent(
                    networkId, fromSnapshot, toSnapshot, ChangeType.BASELINE_MISMATCH,
                    EntityType.DEVICE, key, def,
                    Map.of(
                        "expected", orEmpty(def.getEntityValue()),
                        "observed", orEmpty(macToIp.get(mac)))));
          }
        }
        case GATEWAY -> {
          // Keyed by IP: a declared gateway that no longer answers is the point of baselining it.
          if (!seenIps.contains(key)) {
            events.add(
                baselineEvent(
                    networkId, fromSnapshot, toSnapshot, ChangeType.BASELINE_MISSING,
                    // ISP, matching the existing GATEWAY_CHANGE event — a gateway is keyed by
                    // IP rather than MAC, and this is the type that already carries that shape.
                    EntityType.ISP, key, def,
                    Map.of("expected", orEmpty(def.getEntityValue()))));
          }
        }
        default -> {
          // PROTOCOL / APP / VPN_FINGERPRINT — see the allowlist note above.
        }
      }
    }
    return events;
  }

  private static <V> Map<String, V> normaliseKeys(Map<String, V> source) {
    Map<String, V> result = new HashMap<>();
    source.forEach((k, v) -> result.put(MacAddress.normalise(k), v));
    return result;
  }

  /** A declared value contradicts the observed one only when both are present and differ. */
  private static boolean contradicts(String declared, String observed) {
    if (declared == null || declared.isBlank() || observed == null || observed.isBlank()) {
      return false; // nothing declared to contradict, or nothing observed to compare against
    }
    return !declared.trim().equalsIgnoreCase(observed.trim());
  }

  private NetworkChangeEventEntity baselineEvent(
      UUID networkId,
      NetworkSnapshotEntity fromSnapshot,
      NetworkSnapshotEntity toSnapshot,
      ChangeType type,
      EntityType entityType,
      String entityKey,
      BaselineDefinitionEntity def,
      Map<String, Object> extra) {

    Map<String, Object> newValue = new HashMap<>(extra);
    newValue.put("entryType", def.getEntryType().name());
    newValue.put("notes", orEmpty(def.getNotes()));
    // A contradicted binding is what ARP spoofing looks like; a missing declared entity is a
    // change worth reviewing but not on its own an attack signature.
    Severity severity =
        type == ChangeType.BASELINE_MISMATCH ? Severity.CRITICAL : Severity.WARNING;
    return buildEvent(
        networkId, fromSnapshot, toSnapshot, type, entityType, entityKey, null, newValue, severity);
  }

  /**
   * Propagate a role change on {@code fileId} forward: for each network the file belongs to, carry
   * the label forward and re-validate every snapshot after it. Lets labelling a snapshot take effect
   * immediately across the chain, rather than only when the next snapshot is ingested (#369).
   */
  public void propagateRoleChange(UUID fileId) {
    for (NetworkSnapshotEntity snap : snapshotRepository.findByFileId(fileId)) {
      List<NetworkSnapshotEntity> ordered =
          snapshotRepository.findByNetworkIdOrderBySnapshotOrderAsc(snap.getNetwork().getId());
      int idx = -1;
      for (int i = 0; i < ordered.size(); i++) {
        if (ordered.get(i).getId().equals(snap.getId())) {
          idx = i;
          break;
        }
      }
      if (idx < 0) continue;
      for (int i = idx; i + 1 < ordered.size(); i++) {
        recomputeLabelStale(ordered.get(i), ordered.get(i + 1));
      }
    }
  }

  /** Re-run only the label-staleness signal for one transition, leaving other events untouched. */
  private void recomputeLabelStale(NetworkSnapshotEntity from, NetworkSnapshotEntity to) {
    changeEventRepository.deleteByToSnapshotIdAndChangeType(to.getId(), ChangeType.LABEL_STALE);
    changeEventRepository.saveAll(detectStaleLabels(to.getFile().getId(), from, to));
  }

  // ── Signal 1: Device MAC presence ────────────────────────────────────────────

  private List<NetworkChangeEventEntity> detectMacChanges(
      UUID fromFileId,
      UUID toFileId,
      NetworkSnapshotEntity fromSnapshot,
      NetworkSnapshotEntity toSnapshot) {

    Map<String, HostFacts> fromHosts = macMap(fromFileId);
    Map<String, HostFacts> toHosts = macMap(toFileId);

    List<NetworkChangeEventEntity> events = new ArrayList<>();

    // New MACs in toSnapshot
    for (Map.Entry<String, HostFacts> entry : toHosts.entrySet()) {
      if (!fromHosts.containsKey(entry.getKey())) {
        HostFacts h = entry.getValue();
        events.add(
            buildEvent(
                toSnapshot.getNetwork().getId(),
                fromSnapshot,
                toSnapshot,
                ChangeType.MAC_ADDED,
                EntityType.DEVICE,
                h.mac(),
                null,
                Map.of(
                    "ip", orEmpty(h.ip()),
                    "manufacturer", orEmpty(h.manufacturer()),
                    "deviceType", orEmpty(h.deviceType())),
                Severity.WARNING));
      }
    }

    // MACs gone from toSnapshot are surfaced as absent entities in the UI — no event needed

    return events;
  }

  // ── Signal 1b: a device's OS family changed (#1487) ─────────────────────────

  private List<NetworkChangeEventEntity> detectOsChanges(
      UUID fromFileId, UUID toFileId, NetworkSnapshotEntity fromSnapshot, NetworkSnapshotEntity toSnapshot) {
    if (fromFileId == null || osFingerprints == null) return List.of();
    List<NetworkChangeEventEntity> events = new ArrayList<>();
    LocalityRules rules = effectiveCidrs(toSnapshot);
    for (OsChange c : osChanges(hostClassificationLookup.hostFacts(fromFileId), hostClassificationLookup.hostFacts(toFileId),
        osFingerprints.guessesFor(fromFileId), osFingerprints.guessesFor(toFileId), rules)) {
      events.add(buildEvent(toSnapshot.getNetwork().getId(), fromSnapshot, toSnapshot,
          ChangeType.OS_CHANGED, EntityType.DEVICE, c.mac(),
          Map.of("os", c.from(), "ip", orEmpty(c.fromIp())),
          Map.of("os", c.to(), "ip", orEmpty(c.toIp())),
          Severity.WARNING));
    }
    return events;
  }

  // ── Signal 1c: the network's own infrastructure (#1463) ─────────────────────

  /**
   * A new spanning-tree root, or a router the network hadn't shown before. The root bridge is the
   * switch every other one defers to; it changing between captures is a misconfiguration, a switch
   * added with a lower priority, or a host claiming the root to see traffic. Compared only for a
   * VLAN both captures saw BPDUs for, so a capture taken elsewhere (no BPDUs) raises nothing. A
   * router is new when neither its OSPF router ID nor its address sent hellos in the previous
   * capture, and only when that capture saw routing hellos at all, for the same reason.
   */
  private List<NetworkChangeEventEntity> detectInfrastructureChanges(
      UUID fromFileId, UUID toFileId, NetworkSnapshotEntity fromSnapshot, NetworkSnapshotEntity toSnapshot) {
    if (fromFileId == null) return List.of();
    List<NetworkChangeEventEntity> events = new ArrayList<>();
    UUID networkId = toSnapshot.getNetwork().getId();
    if (linkAnnouncements != null) {
      for (RootChange c : rootChanges(linkAnnouncements.spanningTreeRoots(fromFileId),
          linkAnnouncements.spanningTreeRoots(toFileId))) {
        events.add(buildEvent(networkId, fromSnapshot, toSnapshot,
            ChangeType.STP_ROOT_CHANGED, EntityType.INFRASTRUCTURE,
            c.vlan() == null ? "spanning tree" : "VLAN " + c.vlan(),
            Map.of("root", c.from()), Map.of("root", c.to()), Severity.WARNING));
      }
    }
    if (serviceAnnouncements != null) {
      for (var r : newRouters(serviceAnnouncements.routers(fromFileId), serviceAnnouncements.routers(toFileId))) {
        events.add(buildEvent(networkId, fromSnapshot, toSnapshot,
            ChangeType.NEW_ROUTER, EntityType.INFRASTRUCTURE, r.ip(), null,
            r.routerId() == null
                ? Map.of("protocol", r.protocol(), "ip", r.ip())
                : Map.of("protocol", r.protocol(), "ip", r.ip(), "routerId", r.routerId()),
            Severity.WARNING));
      }
    }
    return events;
  }

  /** A VLAN's spanning-tree root, before and after. */
  record RootChange(Integer vlan, String from, String to) {}

  static List<RootChange> rootChanges(
      List<com.tracepcap.analysis.spi.LinkAnnouncementLookup.SpanningTreeRoot> before,
      List<com.tracepcap.analysis.spi.LinkAnnouncementLookup.SpanningTreeRoot> after) {
    Map<Integer, String> was = new HashMap<>();
    before.forEach(r -> was.put(r.vlan(), r.root()));
    List<RootChange> out = new ArrayList<>();
    for (var r : after) {
      String old = was.get(r.vlan());
      if (old != null && !old.equals(r.root())) out.add(new RootChange(r.vlan(), old, r.root()));
    }
    return out;
  }

  static List<com.tracepcap.analysis.spi.ServiceAnnouncementLookup.Router> newRouters(
      List<com.tracepcap.analysis.spi.ServiceAnnouncementLookup.Router> before,
      List<com.tracepcap.analysis.spi.ServiceAnnouncementLookup.Router> after) {
    if (before.isEmpty()) return List.of(); // no hellos last time: nothing to compare against
    java.util.Set<String> ids = new java.util.HashSet<>();
    java.util.Set<String> ips = new java.util.HashSet<>();
    before.forEach(r -> {
      if (r.routerId() != null) ids.add(r.routerId());
      ips.add(r.ip());
    });
    java.util.Map<String, com.tracepcap.analysis.spi.ServiceAnnouncementLookup.Router> fresh = new java.util.LinkedHashMap<>();
    for (var r : after) {
      boolean known = (r.routerId() != null && ids.contains(r.routerId())) || ips.contains(r.ip());
      if (!known) fresh.putIfAbsent(r.ip(), r); // one event per address, whichever protocols
    }
    return List.copyOf(fresh.values());
  }

  /** A device whose OS family changed: its MAC, and its OS and address before and after. */
  record OsChange(String mac, String from, String fromIp, String to, String toIp) {}

  /**
   * The devices (same MAC) whose TCP handshakes fingerprint as another OS family in the later
   * capture: Windows before, Unix now, or the other way. A device is a MAC on exactly one address
   * inside the network in each capture: a router's MAC fronts every off-subnet address, and a
   * multi-address host's guesses could be two machines'. Only confident, exact guesses (60 or
   * more, quirks matched), and only the family (the signature's class), so a version, or the
   * signature files' spellings of one OS ("Mac OS X", "MacOS X"), don't raise it.
   */
  static List<OsChange> osChanges(
      List<HostFacts> fromHosts, List<HostFacts> toHosts,
      List<com.tracepcap.analysis.spi.OsFingerprintLookup.OsGuess> fromGuesses,
      List<com.tracepcap.analysis.spi.OsFingerprintLookup.OsGuess> toGuesses, LocalityRules rules) {
    Map<String, String> before = deviceAddresses(fromHosts, rules);
    Map<String, String> after = deviceAddresses(toHosts, rules);
    Map<String, com.tracepcap.analysis.spi.OsFingerprintLookup.OsGuess> osBefore = bestOsByIp(fromGuesses);
    Map<String, com.tracepcap.analysis.spi.OsFingerprintLookup.OsGuess> osAfter = bestOsByIp(toGuesses);
    List<OsChange> out = new ArrayList<>();
    for (var e : after.entrySet()) {
      String wasIp = before.get(e.getKey());
      if (wasIp == null) continue;
      var a = osBefore.get(wasIp);
      var b = osAfter.get(e.getValue());
      if (a == null || b == null || a.osClass().equals(b.osClass())) continue;
      out.add(new OsChange(e.getKey(), a.label(), wasIp, b.label(), e.getValue()));
    }
    return out;
  }

  /** Each MAC (normalised) on exactly one address inside the network; others are left out. */
  private static Map<String, String> deviceAddresses(List<HostFacts> hosts, LocalityRules rules) {
    Map<String, java.util.Set<String>> ips = new java.util.HashMap<>();
    for (HostFacts h : hosts) {
      if (h.mac() == null || h.mac().isBlank() || h.ip() == null) continue;
      String mac = com.tracepcap.common.net.MacAddress.normalise(h.mac());
      if (mac == null) continue;
      ips.computeIfAbsent(mac, k -> new java.util.HashSet<>()).add(h.ip());
    }
    Map<String, String> out = new java.util.HashMap<>();
    ips.forEach((mac, set) -> {
      if (set.size() != 1) return;
      String ip = set.iterator().next();
      boolean inside = com.tracepcap.common.net.IpAddress.parse(ip).map(a -> a.isLocal(rules)).orElse(false);
      if (inside) out.put(mac, ip);
    });
    return out;
  }

  /**
   * Each address's most confident exact OS guess of a known family (Windows or Unix), its own SYNs
   * before its SYN-ACKs; a tool's fingerprint isn't one.
   */
  private static Map<String, com.tracepcap.analysis.spi.OsFingerprintLookup.OsGuess> bestOsByIp(
      List<com.tracepcap.analysis.spi.OsFingerprintLookup.OsGuess> guesses) {
    Map<String, com.tracepcap.analysis.spi.OsFingerprintLookup.OsGuess> out = new java.util.HashMap<>();
    for (var g : guesses) {
      if (g.tool() || g.fuzzy() || g.confidence() < 60) continue;
      if (!"win".equals(g.osClass()) && !"unix".equals(g.osClass())) continue;
      var cur = out.get(g.ip());
      boolean better = cur == null
          || ("REQUEST".equals(g.side()) && !"REQUEST".equals(cur.side()))
          || (java.util.Objects.equals(g.side(), cur.side()) && g.confidence() > cur.confidence());
      if (better) out.put(g.ip(), g);
    }
    return out;
  }

  // ── Signal 2: IP ↔ MAC binding drift ────────────────────────────────────────

  private List<NetworkChangeEventEntity> detectIpMacDrift(
      UUID fromFileId,
      UUID toFileId,
      NetworkSnapshotEntity fromSnapshot,
      NetworkSnapshotEntity toSnapshot) {

    if (fromFileId == null) return List.of();

    Map<String, String> fromMacToIp = macToIpMap(fromFileId);
    Map<String, String> toMacToIp = macToIpMap(toFileId);
    Map<String, String> fromIpToMac = invertMap(fromMacToIp);
    Map<String, String> toIpToMac = invertMap(toMacToIp);

    List<NetworkChangeEventEntity> events = new ArrayList<>();

    // MAC → IP change (same MAC, different IP; e.g. DHCP reassignment) — WARNING
    for (Map.Entry<String, String> entry : toMacToIp.entrySet()) {
      String mac = entry.getKey();
      String toIp = entry.getValue();
      String fromIp = fromMacToIp.get(mac);
      if (fromIp != null && !fromIp.equals(toIp)) {
        events.add(
            buildEvent(
                toSnapshot.getNetwork().getId(),
                fromSnapshot,
                toSnapshot,
                ChangeType.IP_MAC_DRIFT,
                EntityType.IP_MAC_BINDING,
                mac,
                Map.of("mac", mac, "ip", fromIp),
                Map.of("mac", mac, "ip", toIp),
                Severity.WARNING));
      }
    }

    // IP → MAC change (same IP, different MAC; possible ARP spoofing) — CRITICAL
    // Reported independently: a device may simultaneously change its own IP (DHCP drift)
    // AND claim another IP via ARP — both events are meaningful.
    for (Map.Entry<String, String> entry : toIpToMac.entrySet()) {
      String ip = entry.getKey();
      String toMac = entry.getValue();
      String fromMac = fromIpToMac.get(ip);
      if (fromMac != null && !fromMac.equals(toMac)) {
        events.add(
            buildEvent(
                toSnapshot.getNetwork().getId(),
                fromSnapshot,
                toSnapshot,
                ChangeType.IP_MAC_DRIFT,
                EntityType.IP_MAC_BINDING,
                ip,
                Map.of("ip", ip, "mac", fromMac),
                Map.of("ip", ip, "mac", toMac),
                Severity.CRITICAL));
      }
    }

    return events;
  }

  // ── Signal 3: ISP / ASN / Gateway change ────────────────────────────────────

  private List<NetworkChangeEventEntity> detectIspAsnChanges(
      UUID fromFileId,
      UUID toFileId,
      NetworkSnapshotEntity fromSnapshot,
      NetworkSnapshotEntity toSnapshot) {

    if (fromFileId == null) return List.of();

    LocalityRules fromCidrs = effectiveCidrs(fromSnapshot);
    LocalityRules toCidrs = effectiveCidrs(toSnapshot);
    Set<String> fromExternalIps = externalIpsForFile(fromFileId, fromCidrs);
    Set<String> toExternalIps = externalIpsForFile(toFileId, toCidrs);

    Map<String, IpAttribution> fromGeo = geoMapFor(fromExternalIps);
    Map<String, IpAttribution> toGeo = geoMapFor(toExternalIps);

    // Build ASN key sets: "asn|org"
    Map<String, IpAttribution> fromAsns = asnMap(fromGeo);
    Map<String, IpAttribution> toAsns = asnMap(toGeo);

    List<NetworkChangeEventEntity> events = new ArrayList<>();

    // New ASNs
    for (Map.Entry<String, IpAttribution> entry : toAsns.entrySet()) {
      if (!fromAsns.containsKey(entry.getKey())) {
        IpAttribution geo = entry.getValue();
        events.add(
            buildEvent(
                toSnapshot.getNetwork().getId(),
                fromSnapshot,
                toSnapshot,
                ChangeType.ASN_CHANGE,
                EntityType.ISP,
                entry.getKey(),
                null,
                Map.of(
                    "asn", orEmpty(geo.asn()),
                    "org", orEmpty(geo.org()),
                    "orgKind", orEmpty(com.tracepcap.common.net.OrgKind.label(geo.org())),
                    "country", orEmpty(geo.countryCode())),
                Severity.INFO));
      }
    }

    // Lost ASNs are not actionable on their own — gateway change covers the important case

    // Gateway heuristic: top-traffic external IP
    String fromGateway = topExternalIp(fromFileId, fromGeo, fromCidrs);
    String toGateway = topExternalIp(toFileId, toGeo, toCidrs);
    // (rules threaded through so force-public overrides beat RFC1918)
    if (fromGateway != null && toGateway != null && !fromGateway.equals(toGateway)) {
      IpAttribution fromGeoEntry = fromGeo.get(fromGateway);
      IpAttribution toGeoEntry = toGeo.get(toGateway);
      events.add(
          buildEvent(
              toSnapshot.getNetwork().getId(),
              fromSnapshot,
              toSnapshot,
              ChangeType.GATEWAY_CHANGE,
              EntityType.ISP,
              "gateway",
              Map.of(
                  "ip", fromGateway,
                  "asn", fromGeoEntry != null ? orEmpty(fromGeoEntry.asn()) : "",
                  "org", fromGeoEntry != null ? orEmpty(fromGeoEntry.org()) : "",
                  "orgKind", fromGeoEntry != null ? orEmpty(com.tracepcap.common.net.OrgKind.label(fromGeoEntry.org())) : ""),
              Map.of(
                  "ip", toGateway,
                  "asn", toGeoEntry != null ? orEmpty(toGeoEntry.asn()) : "",
                  "org", toGeoEntry != null ? orEmpty(toGeoEntry.org()) : "",
                  "orgKind", toGeoEntry != null ? orEmpty(com.tracepcap.common.net.OrgKind.label(toGeoEntry.org())) : ""),
              Severity.CRITICAL));
    }

    return events;
  }

  // ── Signal 4: VPN / Protocol / Application drift ────────────────────────────

  private List<NetworkChangeEventEntity> detectProtocolAppDrift(
      UUID fromFileId,
      UUID toFileId,
      NetworkSnapshotEntity fromSnapshot,
      NetworkSnapshotEntity toSnapshot) {

    if (fromFileId == null) return List.of();

    List<ConversationFacts> fromConvs = conversationLookup.conversationFacts(fromFileId);
    List<ConversationFacts> toConvs = conversationLookup.conversationFacts(toFileId);

    Set<String> fromApps = appSet(fromConvs);
    Set<String> toApps = appSet(toConvs);
    Set<String> fromProtos = protoSet(fromConvs);
    Set<String> toProtos = protoSet(toConvs);
    Set<String> fromVpn = vpnSet(fromConvs);
    Set<String> toVpn = vpnSet(toConvs);

    List<NetworkChangeEventEntity> events = new ArrayList<>();

    // App drift
    for (String app : toApps) {
      if (!fromApps.contains(app)) {
        boolean vpnRelated = app.toUpperCase().contains("VPN");
        events.add(
            buildEvent(
                toSnapshot.getNetwork().getId(),
                fromSnapshot,
                toSnapshot,
                ChangeType.APP_ADDED,
                EntityType.APP,
                app,
                null,
                Map.of("app", app),
                vpnRelated ? Severity.WARNING : Severity.INFO));
      }
    }
    // Removed apps are surfaced as absent entities in the UI — no event needed

    // Protocol drift
    for (String proto : toProtos) {
      if (!fromProtos.contains(proto)) {
        events.add(
            buildEvent(
                toSnapshot.getNetwork().getId(),
                fromSnapshot,
                toSnapshot,
                ChangeType.PROTOCOL_ADDED,
                EntityType.PROTOCOL,
                proto,
                null,
                Map.of("protocol", proto),
                Severity.INFO));
      }
    }
    // Removed protocols are surfaced as absent entities in the UI — no event needed

    // VPN fingerprint drift
    for (String risk : toVpn) {
      if (!fromVpn.contains(risk)) {
        events.add(
            buildEvent(
                toSnapshot.getNetwork().getId(),
                fromSnapshot,
                toSnapshot,
                ChangeType.VPN_DRIFT,
                EntityType.APP,
                risk,
                null,
                Map.of("riskType", risk),
                Severity.CRITICAL));
      }
    }
    // VPN fingerprint gone is a meaningful signal — someone stopped using a VPN
    for (String risk : fromVpn) {
      if (!toVpn.contains(risk)) {
        events.add(
            buildEvent(
                toSnapshot.getNetwork().getId(),
                fromSnapshot,
                toSnapshot,
                ChangeType.VPN_DRIFT,
                EntityType.APP,
                risk,
                Map.of("riskType", risk),
                null,
                Severity.WARNING));
      }
    }

    return events;
  }

  // ── Signal 6: Security posture drift (IDS / risks / signatures / file types) ──

  /**
   * Emit change events when the security-relevant signals analysis mode computes per capture appear
   * or disappear between two snapshots. This is the differential complement to the snapshot Security
   * tab: the tab shows the absolute posture, this flags what newly appeared (or cleared).
   *
   * <p>Signals and severities:
   *
   * <ul>
   *   <li><b>Suricata IDS alerts</b> — added: CRITICAL (a fresh IDS hit is high-signal), removed: INFO.
   *   <li><b>Custom signatures</b> — added: CRITICAL, removed: INFO.
   *   <li><b>nDPI flow risks</b> — added: WARNING, removed: INFO. VPN risks are intentionally
   *       excluded here because {@code detectProtocolAppDrift} already reports them as VPN_DRIFT;
   *       double-reporting would clutter the feed.
   *   <li><b>Detected file types</b> — added: INFO only. Removals are noisy (content simply not
   *       re-transferred) and not actionable, so they are not reported.
   * </ul>
   */
  private List<NetworkChangeEventEntity> detectSecurityDrift(
      UUID fromFileId,
      UUID toFileId,
      NetworkSnapshotEntity fromSnapshot,
      NetworkSnapshotEntity toSnapshot) {

    if (fromFileId == null) return List.of();

    List<NetworkChangeEventEntity> events = new ArrayList<>();

    // Fetch distinct signal values directly from the DB rather than loading full conversation
    // entities into memory — the repository already provides purpose-built distinct queries, which
    // scale to large captures. All sets are null/blank-cleaned before reaching diffSecurity's Map.of.

    // IDS alerts (Suricata) — added CRITICAL, removed INFO
    diffSecurity(
        events, fromSnapshot, toSnapshot,
        cleanSet(conversationLookup.distinctValues(fromFileId, Facet.SURICATA_ALERT)),
        cleanSet(conversationLookup.distinctValues(toFileId, Facet.SURICATA_ALERT)),
        "ids", Severity.CRITICAL, true);

    // Custom signatures — added CRITICAL, removed INFO
    diffSecurity(
        events, fromSnapshot, toSnapshot,
        cleanSet(conversationLookup.distinctValues(fromFileId, Facet.CUSTOM_SIGNATURE)),
        cleanSet(conversationLookup.distinctValues(toFileId, Facet.CUSTOM_SIGNATURE)),
        "signature", Severity.CRITICAL, true);

    // nDPI flow risks (excluding VPN, handled by VPN_DRIFT) — added WARNING, removed INFO
    diffSecurity(
        events, fromSnapshot, toSnapshot,
        nonVpnRiskSet(conversationLookup.distinctValues(fromFileId, Facet.RISK_TYPE)),
        nonVpnRiskSet(conversationLookup.distinctValues(toFileId, Facet.RISK_TYPE)),
        "risk", Severity.WARNING, true);

    // Detected file types — added INFO only (removals not actionable)
    diffSecurity(
        events, fromSnapshot, toSnapshot,
        cleanSet(conversationLookup.distinctValues(fromFileId, Facet.FILE_TYPE)),
        cleanSet(conversationLookup.distinctValues(toFileId, Facet.FILE_TYPE)),
        "fileType", Severity.INFO, false);

    return events;
  }

  /**
   * Set-diff two security-signal sets and append ADDED (and, when {@code reportRemoved}, REMOVED)
   * events. {@code signalKind} tags the {@code newValue}/{@code oldValue} payload so the UI can
   * label it (e.g. "ids", "risk"). Added events carry {@code addedSeverity}; removed events are
   * always INFO (a cleared signal is informational, not alarming).
   */
  private void diffSecurity(
      List<NetworkChangeEventEntity> events,
      NetworkSnapshotEntity fromSnapshot,
      NetworkSnapshotEntity toSnapshot,
      Set<String> from,
      Set<String> to,
      String signalKind,
      Severity addedSeverity,
      boolean reportRemoved) {

    for (String v : to) {
      if (!from.contains(v)) {
        events.add(
            buildEvent(
                toSnapshot.getNetwork().getId(), fromSnapshot, toSnapshot,
                ChangeType.SECURITY_ALERT_ADDED, EntityType.SECURITY, v,
                null, Map.of("signalKind", signalKind, "value", v), addedSeverity));
      }
    }
    if (reportRemoved) {
      for (String v : from) {
        if (!to.contains(v)) {
          events.add(
              buildEvent(
                  toSnapshot.getNetwork().getId(), fromSnapshot, toSnapshot,
                  ChangeType.SECURITY_ALERT_REMOVED, EntityType.SECURITY, v,
                  Map.of("signalKind", signalKind, "value", v), null, Severity.INFO));
        }
      }
    }
  }

  /** nDPI flow risks excluding VPN-related ones (those are reported as VPN_DRIFT). */
  private Set<String> nonVpnRiskSet(List<String> risks) {
    if (risks == null) return Set.of();
    return risks.stream()
        .filter(r -> r != null && !r.isBlank() && !r.toUpperCase().contains("VPN"))
        .collect(Collectors.toSet());
  }

  /** Null-safe distinct non-blank set from a (possibly null) list of strings. */
  private Set<String> cleanSet(List<String> values) {
    if (values == null) return Set.of();
    return values.stream().filter(s -> s != null && !s.isBlank()).collect(Collectors.toSet());
  }

  // ── Helpers ──────────────────────────────────────────────────────────────────

  private NetworkChangeEventEntity buildEvent(
      UUID networkId,
      NetworkSnapshotEntity fromSnapshot,
      NetworkSnapshotEntity toSnapshot,
      ChangeType changeType,
      EntityType entityType,
      String entityKey,
      Map<String, Object> oldValue,
      Map<String, Object> newValue,
      Severity severity) {

    return NetworkChangeEventEntity.builder()
        .network(toSnapshot.getNetwork())
        .fromSnapshot(fromSnapshot)
        .toSnapshot(toSnapshot)
        .changeType(changeType)
        .entityType(entityType)
        .entityKey(entityKey)
        .oldValue(oldValue)
        .newValue(newValue)
        .severity(severity)
        .detectedAt(LocalDateTime.now())
        .build();
  }

  private Map<String, HostFacts> macMap(UUID fileId) {
    if (fileId == null) return Map.of();
    return hostClassificationLookup.hostFacts(fileId).stream()
        .filter(h -> h.mac() != null && !h.mac().isBlank())
        .collect(Collectors.toMap(HostFacts::mac, h -> h, (a, b) -> a));
  }

  private Map<String, String> macToIpMap(UUID fileId) {
    if (fileId == null) return Map.of();
    return hostClassificationLookup.hostFacts(fileId).stream()
        .filter(h -> h.mac() != null && !h.mac().isBlank() && h.ip() != null)
        .collect(Collectors.toMap(HostFacts::mac, HostFacts::ip, (a, b) -> a));
  }

  private Map<String, String> invertMap(Map<String, String> map) {
    Map<String, String> result = new HashMap<>();
    map.forEach((k, v) -> result.putIfAbsent(v, k));
    return result;
  }

  private Set<String> externalIpsForFile(UUID fileId, LocalityRules rules) {
    if (fileId == null) return Set.of();
    return conversationLookup.conversationFacts(fileId).stream()
        .flatMap(c -> Stream.of(c.flow().srcIp(), c.flow().dstIp()))
        .filter(ip -> ip != null && !rules.isLocal(ip))
        .collect(Collectors.toSet());
  }

  private Map<String, IpAttribution> geoMapFor(Set<String> ips) {
    return geoOrgLookup.attributionFor(ips);
  }

  /**
   * Builds a map of ASN → the first attribution seen with it.
   *
   * <p>Keyed on the ASN alone, deliberately. The key was once {@code asn|org}, which made an ASN's
   * identity depend on its org name — so an org enriched from unknown to known (or a lookup that
   * came back empty this time) presented as a brand-new ASN and raised a spurious ASN_CHANGE. The
   * {@link IpAttribution} contract is that a null field means "unknown", never "changed"; keying on
   * a field that may be absent breaks that. The org still travels on the event for display.
   */
  Map<String, IpAttribution> asnMap(Map<String, IpAttribution> geoMap) {
    Map<String, IpAttribution> result = new HashMap<>();
    for (IpAttribution geo : geoMap.values()) {
      if (geo.asn() != null && !geo.asn().isBlank()) {
        result.putIfAbsent(geo.asn(), geo);
      }
    }
    return result;
  }

  /** Returns the external IP with the highest total bytes for a file (gateway heuristic). */
  private String topExternalIp(
      UUID fileId, Map<String, IpAttribution> geoMap, LocalityRules rules) {
    if (fileId == null || geoMap.isEmpty()) return null;
    Map<String, Long> ipBytes = new HashMap<>();
    for (ConversationFacts c : conversationLookup.conversationFacts(fileId)) {
      String dst = c.flow().dstIp();
      String src = c.flow().srcIp();
      String external = null;
      if (dst != null && !rules.isLocal(dst) && geoMap.containsKey(dst)) external = dst;
      else if (src != null && !rules.isLocal(src) && geoMap.containsKey(src))
        external = src;
      if (external != null) {
        ipBytes.merge(external, c.flow().totalBytes(), Long::sum);
      }
    }
    return ipBytes.entrySet().stream()
        .max(Map.Entry.comparingByValue())
        .map(Map.Entry::getKey)
        .orElse(null);
  }

  private Set<String> appSet(List<ConversationFacts> convs) {
    return convs.stream()
        .map(c -> c.findings().appName())
        .filter(a -> a != null && !a.isBlank())
        .map(String::toUpperCase)
        .collect(Collectors.toSet());
  }

  private Set<String> protoSet(List<ConversationFacts> convs) {
    return convs.stream()
        .map(c -> c.findings().tsharkProtocol())
        .filter(p -> p != null && !p.isBlank())
        .map(String::toUpperCase)
        .collect(Collectors.toSet());
  }

  private Set<String> vpnSet(List<ConversationFacts> convs) {
    return convs.stream()
        .flatMap(c -> c.findings().flowRisks().stream())
        .filter(r -> r != null && r.toUpperCase().contains("VPN"))
        .collect(Collectors.toSet());
  }

  /**
   * Locality inputs for a file's classification: snapshot-scoped private CIDRs plus the global
   * classification overrides (which can force either PRIVATE or PUBLIC).
   */


  /**
   * Returns the locality rules for a snapshot: its own subnet overrides as private CIDRs if any are
   * defined (otherwise the global private ranges), always paired with the global classification
   * overrides so force-public rules apply regardless of snapshot scope.
   */
  /**
   * Locality for a snapshot: its network's configuration (the default with the network's own
   * entries layered on, #915 phase 4), plus this snapshot's own subnet
   * definitions as extra internal ranges (#733).
   *
   * <p>The override precedence used to live here and nowhere else, which is why a range declared
   * internal was honoured by change detection and ignored by the subnet view, the story narrative
   * and the cluster graph. It now comes from the shared policy; only the per-snapshot CIDRs, which
   * are genuinely local to the monitor, are still assembled here.
   */
  /** What's inside the network for this snapshot: its subnet overrides, else the network's ranges. */
  LocalityRules localityFor(NetworkSnapshotEntity snapshot) {
    return effectiveCidrs(snapshot);
  }

  private LocalityRules effectiveCidrs(NetworkSnapshotEntity snapshot) {
    // The snapshot's network's ranges: its own entries layered on the default (#915 phase 4).
    UUID networkId = snapshot != null ? snapshotNetworkId(snapshot) : null;
    List<CustomPrivateRangeEntity> ranges = customPrivateRangeService.loadRanges(networkId);
    if (snapshot != null) {
      List<SnapshotSubnetOverrideEntity> overrides =
          snapshotSubnetOverrideRepository.findBySnapshotId(snapshot.getId());
      if (!overrides.isEmpty()) {
        List<String> snapshotCidrs =
            overrides.stream()
                .map(SnapshotSubnetOverrideEntity::getCidr)
                .collect(Collectors.toList());
        return localityPolicy.currentRules(networkId, ip -> customPrivateRangeService.isInCidrs(ip, snapshotCidrs));
      }
    }
    List<String> privateCidrs =
        ranges.stream()
            .filter(e -> e.getClassification() == IpClassification.PRIVATE)
            .map(CustomPrivateRangeEntity::getCidr)
            .collect(Collectors.toList());
    return localityPolicy.currentRules(
        networkId, ip -> customPrivateRangeService.isInCidrs(ip, privateCidrs));
  }

  /** The snapshot's network id, without initialising a lazy proxy. */
  private static UUID snapshotNetworkId(NetworkSnapshotEntity snapshot) {
    return snapshot.getNetwork() == null ? null : snapshot.getNetwork().getId();
  }

  private static String orEmpty(String s) {
    return s != null ? s : "";
  }
}
