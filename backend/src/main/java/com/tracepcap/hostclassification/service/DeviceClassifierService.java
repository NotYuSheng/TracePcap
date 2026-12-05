package com.tracepcap.hostclassification.service;

import com.tracepcap.common.net.MacAddress;

import com.tracepcap.analysis.entity.HostClassificationEntity;
import com.tracepcap.analysis.service.HostnameResolverService;
import com.tracepcap.analysis.service.PcapParserService;
import com.tracepcap.analysis.service.WindowsIdentityResolverService.Claim;
import com.tracepcap.analysis.spi.ClassificationHint;
import com.tracepcap.analysis.spi.HostClassifier;
import com.tracepcap.hostclassification.service.classifier.DeviceClassificationSignal;
import com.tracepcap.hostclassification.service.classifier.DeviceTypes;
import com.tracepcap.hostclassification.service.classifier.HostContext;
import com.tracepcap.hostclassification.service.classifier.HostProfile;
import com.tracepcap.hostclassification.service.classifier.ScoreBoard;
import com.tracepcap.hostclassification.service.classifier.signals.CustomRuleClassificationSignal;
import com.tracepcap.file.entity.FileEntity;
import jakarta.annotation.PostConstruct;
import java.io.BufferedReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/**
 * Classifies each unique host in a PCAP capture into a device category using a multi-signal
 * heuristic:
 *
 * <ol>
 *   <li><b>MAC OUI lookup</b> – first 3 octets of the MAC resolve to a vendor (Apple → mobile/
 *       laptop, Cisco → router, etc.)
 *   <li><b>TTL fingerprinting</b> – initial TTL ≈128 → Windows (laptop/desktop); ≈64 →
 *       Linux/Android/iOS (server, mobile, router)
 *   <li><b>nDPI app profile</b> – apps observed in conversations (streaming/social → mobile or
 *       laptop; DNS-only → router/server)
 *   <li><b>Traffic patterns</b> – hosts that only receive connections on well-known ports → server;
 *       very high peer count → router; limited app variety + low volume → IoT
 * </ol>
 *
 * <p>Detection rules don't override the result: a rule's classification hint is one more weighted
 * vote ({@code CustomRuleClassificationSignal}, #926), and a human label wins over the vote.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class DeviceClassifierService implements HostClassifier {

  /** Score margin (winner − runner-up) that maps to 100% confidence; smaller margins scale down. */
  private static final int CONFIDENCE_MARGIN_FOR_FULL = 60;

  // -------------------------------------------------------------------------
  // OUI vendor lookup — loaded at startup from /usr/share/wireshark/manuf
  // -------------------------------------------------------------------------

  /** All registered classification signals, injected by Spring (extension seam — add a bean). */
  private final List<DeviceClassificationSignal> signals;

  @Value("${app.wireshark.manuf-path:/usr/share/wireshark/manuf}")
  private String manufFile;

  /** OUI (lower-case "aa:bb:cc") → short vendor name from the manuf file */
  private Map<String, String> ouiVendor = Collections.emptyMap();

  /** Vendor name substring (lower-case) → device-type hint. Checked in order; first match wins. */
  private static final Map<String, String> VENDOR_HINT_OVERLAY = new LinkedHashMap<>();

  static {
    VENDOR_HINT_OVERLAY.put("apple", DeviceTypes.MOBILE);
    VENDOR_HINT_OVERLAY.put("samsung", DeviceTypes.MOBILE);
    VENDOR_HINT_OVERLAY.put("google", DeviceTypes.MOBILE);
    VENDOR_HINT_OVERLAY.put("oneplus", DeviceTypes.MOBILE);
    VENDOR_HINT_OVERLAY.put("xiaomi", DeviceTypes.MOBILE);
    VENDOR_HINT_OVERLAY.put("cisco", DeviceTypes.ROUTER);
    VENDOR_HINT_OVERLAY.put("huawei", DeviceTypes.ROUTER);
    VENDOR_HINT_OVERLAY.put("tp-link", DeviceTypes.ROUTER);
    VENDOR_HINT_OVERLAY.put("tplink", DeviceTypes.ROUTER);
    VENDOR_HINT_OVERLAY.put("netgear", DeviceTypes.ROUTER);
    VENDOR_HINT_OVERLAY.put("asus", DeviceTypes.ROUTER);
    VENDOR_HINT_OVERLAY.put("ubiquiti", DeviceTypes.ROUTER);
    VENDOR_HINT_OVERLAY.put("mikrotik", DeviceTypes.ROUTER);
    VENDOR_HINT_OVERLAY.put("dell", DeviceTypes.LAPTOP_DESKTOP);
    VENDOR_HINT_OVERLAY.put("intel", DeviceTypes.LAPTOP_DESKTOP);
    VENDOR_HINT_OVERLAY.put("lenovo", DeviceTypes.LAPTOP_DESKTOP);
    VENDOR_HINT_OVERLAY.put("hewlett packard", DeviceTypes.LAPTOP_DESKTOP);
    VENDOR_HINT_OVERLAY.put("hp inc", DeviceTypes.LAPTOP_DESKTOP);
    VENDOR_HINT_OVERLAY.put("acer", DeviceTypes.LAPTOP_DESKTOP);
    VENDOR_HINT_OVERLAY.put("raspberry pi", DeviceTypes.IOT);
    VENDOR_HINT_OVERLAY.put("espressif", DeviceTypes.IOT);
    VENDOR_HINT_OVERLAY.put("arduino", DeviceTypes.IOT);
  }

  @PostConstruct
  void loadManufFile() {
    Path path = Path.of(manufFile);
    if (!Files.exists(path)) {
      log.warn("Wireshark manuf file not found at {}; OUI vendor lookup disabled", manufFile);
      return;
    }
    Map<String, String> mutable = new HashMap<>();
    int loaded = 0;
    try (BufferedReader br = Files.newBufferedReader(path)) {
      String line;
      while ((line = br.readLine()) != null) {
        if (line.startsWith("#") || line.isBlank()) continue;
        String[] parts = line.split("\t", 3);
        if (parts.length < 2) continue;
        String rawOui = parts[0].trim();
        if (rawOui.contains("/")) continue; // skip /28 and /36 MA-M / MA-S entries
        String oui = ouiKey(rawOui);
        if (oui == null) continue;

        String name =
            (parts.length >= 3 && !parts[2].isBlank() && !parts[2].trim().startsWith("#"))
                ? parts[2]
                : parts[1];
        int hashIdx = name.indexOf('#');
        if (hashIdx != -1) name = name.substring(0, hashIdx);
        name = name.trim();

        if (name.isEmpty()) continue;
        if (name.length() > 100) name = name.substring(0, 100);

        mutable.put(oui, name);
        loaded++;
      }
    } catch (Exception e) {
      log.warn("Failed to load Wireshark manuf file: {}", e.getMessage());
    }
    ouiVendor = Collections.unmodifiableMap(mutable);
    log.info("Loaded {} OUI entries from {}", loaded, manufFile);
  }

  // -------------------------------------------------------------------------
  // Classification
  // -------------------------------------------------------------------------

  /**
   * Classifies all unique IPs found in the conversations.
   *
   * @param file the FileEntity the conversations belong to
   * @param conversations parsed conversation list
   * @param hostTtls first-seen TTL per source IP
   * @param hostMacs first-seen MAC per source IP
   * @param ruleHints IP → detection rules' weighted device-type votes (#926; may be empty)
   * @param hostnames IP → passively-discovered hostname/source (may be empty)
   * @param serviceRolesByIp IP → service roles the host was detected serving, e.g. {@code "dns"}
   *     (may be empty); feeds role-aware signals and is recorded on each host
   * @param windowsIdentityClaimsByIp IP → Windows sign-in claims (Kerberos/LDAP) observed from the
   *     host (may be empty); feeds {@code WindowsDomainAuthSignal} and sets the signed-in-user
   *     attribute
   * @return one HostClassificationEntity per unique IP
   */
  @Override
  public List<HostClassificationEntity> classify(HostClassifier.ClassificationRequest request) {
    java.util.Map<String, Board> boards = request.boardsOut();
    // Unpacked into the names the body has always used, so this refactor (#421) leaves it untouched.
    FileEntity file = request.file();
    List<PcapParserService.ConversationInfo> conversations = request.conversations();
    Map<String, Integer> hostTtls = request.hostTtls();
    Map<String, String> hostMacs = request.hostMacs();
    Map<String, List<com.tracepcap.analysis.spi.ClassificationHint>> ruleHints = request.ruleHints();
    Map<String, HostnameResolverService.ResolvedHostname> hostnames = request.hostnames();
    Map<String, Set<String>> serviceRolesByIp = request.serviceRolesByIp();
    Map<String, List<Claim>> windowsIdentityClaimsByIp = request.windowsIdentityClaimsByIp();

    // Build per-host profiles from all conversations
    Map<String, HostProfile> profiles = new LinkedHashMap<>();
    for (PcapParserService.ConversationInfo conv : conversations) {
      addToProfile(profiles, conv.getSrcIp(), conv, true);
      addToProfile(profiles, conv.getDstIp(), conv, false);
    }

    List<HostClassificationEntity> results = new ArrayList<>();
    for (Map.Entry<String, HostProfile> entry : profiles.entrySet()) {
      String ip = entry.getKey();
      HostProfile profile = entry.getValue();

      Integer ttl = hostTtls.get(ip);
      String mac = hostMacs.get(ip);
      String manufacturer = resolveManufacturer(mac);
      String ouiHint = resolveOuiHint(mac);
      Set<String> roles = serviceRolesByIp.getOrDefault(ip, Set.of());
      List<Claim> windowsIdentityClaims = windowsIdentityClaimsByIp.getOrDefault(ip, List.of());

      // Run every registered signal into a shared score board; the highest-scoring type wins.
      HostContext ctx =
          new HostContext(
              ip, profile, ttl, mac, manufacturer, ouiHint, null, roles, windowsIdentityClaims,
              ruleHints.getOrDefault(ip, List.of()),
              request.announcedVotes().getOrDefault(ip, List.of()));
      ScoreBoard board = new ScoreBoard();
      for (DeviceClassificationSignal signal : signals) {
        try {
          signal.contribute(ctx, board);
        } catch (Exception e) {
          log.warn("Classification signal '{}' failed for {}: {}", signal.name(), ip, e.getMessage());
        }
      }
      String deviceType = board.winner(DeviceTypes.UNKNOWN);
      int confidence = board.confidence(CONFIDENCE_MARGIN_FOR_FULL);
      java.util.Map.Entry<String, Integer> runnerUp = board.runnerUp();
      Integer winnerScore = board.scores().get(deviceType);

      results.add(
          HostClassificationEntity.builder()
              .file(file)
              .ip(ip)
              .mac(mac)
              .manufacturer(manufacturer)
              .ttl(ttl)
              .deviceType(deviceType)
              .confidence(confidence)
              .serviceRoles(joinRoles(roles))
              .winnerScore(winnerScore)
              .runnerUpType(runnerUp != null ? runnerUp.getKey() : null)
              .runnerUpScore(runnerUp != null ? runnerUp.getValue() : null)
              // Explainability: keep the reasons the vote already produced instead of dropping them.
              .winnerReasons(joinReasons(board.reasonsFor(deviceType)))
              .runnerUpReasons(runnerUp != null ? joinReasons(board.reasonsFor(runnerUp.getKey())) : null)
              .build());
      // The whole board and the rule votes in it, so a rule change can be re-scored (#925).
      boards.put(ip, new Board(board.scores(), board.allReasons(), votingHints(ctx.ruleHints())));
    }

    // Attach passively-discovered hostnames (DHCP/mDNS/NBNS/reverse DNS) to matching hosts.
    if (hostnames != null && !hostnames.isEmpty()) {
      for (HostClassificationEntity host : results) {
        HostnameResolverService.ResolvedHostname rh = hostnames.get(host.getIp());
        if (rh != null) {
          host.setHostname(rh.hostname());
          host.setHostnameSource(rh.source());
        }
      }
    }

    log.info("Classified {} hosts", results.size());
    return results;
  }

  @Override
  public java.util.Optional<Verdict> rescoreRuleVotes(Board stored, List<ClassificationHint> votes) {
    if (stored == null || stored.scores() == null) return java.util.Optional.empty();
    List<ClassificationHint> oldVotes = stored.ruleVotes() == null ? List.of() : stored.ruleVotes();
    List<ClassificationHint> newVotes = votingHints(votes);
    if (new java.util.HashSet<>(oldVotes).equals(new java.util.HashSet<>(newVotes))) return java.util.Optional.empty();
    ScoreBoard board = ScoreBoard.of(stored.scores(), stored.reasons());
    for (ClassificationHint h : oldVotes) board.remove(h.deviceType(), h.weight(), CustomRuleClassificationSignal.reason(h));
    for (ClassificationHint h : newVotes) board.add(h.deviceType(), h.weight(), CustomRuleClassificationSignal.reason(h));
    String deviceType = board.winner(DeviceTypes.UNKNOWN);
    java.util.Map.Entry<String, Integer> runnerUp = board.runnerUp();
    return java.util.Optional.of(
        new Verdict(
            deviceType,
            board.confidence(CONFIDENCE_MARGIN_FOR_FULL),
            board.scores().get(deviceType),
            runnerUp != null ? runnerUp.getKey() : null,
            runnerUp != null ? runnerUp.getValue() : null,
            joinReasons(board.reasonsFor(deviceType)),
            runnerUp != null ? joinReasons(board.reasonsFor(runnerUp.getKey())) : null,
            new Board(board.scores(), board.allReasons(), newVotes)));
  }

  private static List<ClassificationHint> votingHints(List<ClassificationHint> hints) {
    return hints == null ? List.of() : hints.stream().filter(CustomRuleClassificationSignal::votes).toList();
  }

  // -------------------------------------------------------------------------
  // Internal helpers
  // -------------------------------------------------------------------------

  private void addToProfile(
      Map<String, HostProfile> profiles,
      String ip,
      PcapParserService.ConversationInfo conv,
      boolean isSrc) {

    // Broadcast, multicast and the unspecified address are destinations, not machines (#918).
    if (ip == null || !com.tracepcap.common.net.IpLocality.isHostAddress(ip)) return;
    HostProfile p = profiles.computeIfAbsent(ip, k -> new HostProfile());

    p.totalBytes += conv.getTotalBytes() != null ? conv.getTotalBytes() : 0L;
    p.totalPackets += conv.getPacketCount() != null ? conv.getPacketCount() : 0L;
    p.conversationCount++;

    String app = conv.getAppName();
    if (app != null && !app.isBlank()) p.apps.add(app);

    String cat = conv.getCategory();
    if (cat != null && !cat.isBlank()) p.categories.add(cat);

    // Peers are direction-independent — this host talked to the other endpoint either way.
    p.peers.add(isSrc ? conv.getDstIp() : conv.getSrcIp());

    // Direction comes from the MEASURED initiator (#496), NOT from srcIp/dstIp — those are sorted by
    // IP order and do not say who opened the connection. When the initiator is unknown (UDP/ICMP/ARP
    // or a mid-flow capture) we record nothing directional: guessing from ports is the bug this
    // removes, not the fallback.
    String initiatorIp = conv.getInitiatorIp();
    if (initiatorIp != null) {
      if (initiatorIp.equals(ip)) {
        p.measuredInitiations++;
      } else {
        // This host is the responder — its peer opened the connection. The port it was reached on is
        // its own port in the flow (srcPort when it sorted as src, dstPort otherwise).
        p.measuredResponses++;
        Integer myPort = isSrc ? conv.getSrcPort() : conv.getDstPort();
        if (myPort != null) p.respondedOnPorts.add(myPort);
        // The app is one this host SERVED, not merely spoke — gate server/IoT app votes on it (#539).
        if (app != null && !app.isBlank()) p.servedApps.add(app);
      }
    }
  }

  private String resolveManufacturer(String mac) {
    String oui = ouiKey(mac);
    return oui != null ? ouiVendor.get(oui) : null;
  }

  private String resolveOuiHint(String mac) {
    String vendor = resolveManufacturer(mac);
    if (vendor == null) return null;
    String vendorLower = vendor.toLowerCase();
    for (Map.Entry<String, String> entry : VENDOR_HINT_OVERLAY.entrySet()) {
      if (vendorLower.contains(entry.getKey())) return entry.getValue();
    }
    return null;
  }

  private String ouiKey(String mac) {
    // Shared with the baseline comparison (#733) so the OUI lookup and "is this the same device"
    // cannot disagree about what an address spelling means.
    return MacAddress.oui(mac);
  }


  /** Joins detected service roles into the comma-separated form stored on the host (null if none). */
  private String joinRoles(Set<String> roles) {
    return (roles == null || roles.isEmpty()) ? null : String.join(",", roles);
  }

  /**
   * Joins a signal's reasons into the newline-separated form stored on the host (null if none).
   * Newline rather than comma: a reason string may itself contain a comma ("listens on 53, 853").
   */
  private String joinReasons(List<String> reasons) {
    return (reasons == null || reasons.isEmpty()) ? null : String.join("\n", reasons);
  }
}
