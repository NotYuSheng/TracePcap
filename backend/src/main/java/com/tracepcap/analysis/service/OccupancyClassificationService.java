package com.tracepcap.analysis.service;

import com.tracepcap.analysis.entity.ConversationEntity;
import com.tracepcap.analysis.entity.HostClassificationEntity;
import com.tracepcap.analysis.entity.HostTtlWindowEntity;
import com.tracepcap.analysis.entity.IpOccupancyEntity;
import com.tracepcap.analysis.entity.WindowsLogonEntity;
import com.tracepcap.analysis.repository.ConversationRepository;
import com.tracepcap.analysis.repository.HostClassificationRepository;
import com.tracepcap.analysis.repository.HostTtlWindowRepository;
import com.tracepcap.analysis.repository.IpOccupancyRepository;
import com.tracepcap.analysis.repository.WindowsLogonRepository;
import com.tracepcap.analysis.spi.ClassificationHint;
import com.tracepcap.analysis.spi.HostClassifier;
import com.tracepcap.file.entity.FileEntity;
import com.tracepcap.file.repository.FileRepository;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Classifies each device that held an address (#918 item 3, slice 2). An address two devices held
 * in turn used to be classified once, from both devices' traffic together, so a laptop and the
 * phone that got its address later came out as one host with the laptop's name and a blend of the
 * two devices' evidence.
 *
 * <p>Each occupancy is classified by the same classifier, from only what happened in its window:
 *
 * <ul>
 *   <li>the address's conversations that started in [startsAt, endsAt);
 *   <li>the occupancy's MAC (so the vendor is its own) and its DHCP hostname;
 *   <li>the TTL the address sent with during the window;
 *   <li>Windows sign-ins first seen in the window;
 *   <li>detection-rule votes from rules that matched a conversation in the window.
 * </ul>
 *
 * Service roles (DNS server and the like) are the address's, since the service logs aren't split by
 * time. Everything is read back from the database, so a manual split or merge is re-classified the
 * same way as the analysis.
 *
 * <p>The address's own row in {@code host_classifications} is left as it is.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class OccupancyClassificationService {

  private final IpOccupancyRepository occupancies;
  private final ConversationRepository conversations;
  private final HostTtlWindowRepository ttlWindows;
  private final WindowsLogonRepository logons;
  private final HostClassificationRepository hostClassifications;
  private final FileRepository files;
  private final HostClassifier classifier;
  private final NetworkSegmentReader networks;
  private final com.tracepcap.analysis.repository.LinkAnnouncementRepository linkAnnouncements;

  /**
   * What the devices on this address said they are over LLDP/CDP (#1459), for one occupancy: all of
   * it when the address had one device, otherwise only what the MAC of this occupancy's device sent.
   */
  static Map<String, List<ClassificationHint>> announcedVotes(
      String ip, IpOccupancyEntity o, List<com.tracepcap.analysis.entity.LinkAnnouncementEntity> announced,
      boolean onlyDevice) {
    List<LinkAnnouncementResolverService.Placed> mine = new ArrayList<>();
    for (com.tracepcap.analysis.entity.LinkAnnouncementEntity e : announced) {
      boolean sentByIt =
          o.getMac() != null
              && (com.tracepcap.common.net.MacAddress.sameAddress(o.getMac(), e.getMac())
                  || com.tracepcap.common.net.MacAddress.sameAddress(o.getMac(), e.getChassisId()));
      // Placed by the address it gave: the device that held this address when it last said so (a
      // switch sends from a port's MAC, not the one its IP traffic uses).
      boolean heldIt =
          LinkAnnouncementResolverService.MATCHED_BY_MANAGEMENT.equals(e.getMatchedBy())
              && e.getLastSeen() != null
              && within(e.getLastSeen(), o);
      if (onlyDevice || sentByIt || heldIt) {
        mine.add(new LinkAnnouncementResolverService.Placed(ip, e.getMatchedBy(), LinkAnnouncementResolverService.of(e)));
      }
    }
    return LinkAnnouncementResolverService.deviceVotes(mine);
  }

  /** Classifies every occupancy in the capture. Never throws: a failure leaves them unclassified. */
  @Transactional(noRollbackFor = RuntimeException.class)
  public void classifyFile(UUID fileId) {
    try {
      List<IpOccupancyEntity> all = occupancies.findByFileIdOrderByIpAscIdxAsc(fileId);
      if (all.isEmpty()) return;
      FileEntity file = files.findById(fileId).orElse(null);
      if (file == null) return;
      Map<String, List<IpOccupancyEntity>> byIp = new LinkedHashMap<>();
      for (IpOccupancyEntity o : all) byIp.computeIfAbsent(o.getIp(), k -> new ArrayList<>()).add(o);
      byIp.forEach((ip, occ) -> classify(file, ip, occ));
      log.info("Classified {} occupancies of {} reused address(es) in file {}", all.size(), byIp.size(), fileId);
    } catch (RuntimeException e) {
      log.warn("Failed to classify occupancies for file {}: {}", fileId, e.getMessage());
    }
  }

  /** Classifies one address's occupancies (after a split or merge). Never throws. */
  @Transactional(noRollbackFor = RuntimeException.class)
  public void classifyAddress(UUID fileId, String ip) {
    try {
      List<IpOccupancyEntity> occ = occupancies.findByFileIdAndIpOrderByIdx(fileId, ip);
      if (occ.isEmpty()) return;
      files.findById(fileId).ifPresent(file -> classify(file, ip, occ));
    } catch (RuntimeException e) {
      log.warn("Failed to classify occupancies of {} in file {}: {}", ip, fileId, e.getMessage());
    }
  }

  private void classify(FileEntity file, String ip, List<IpOccupancyEntity> occ) {
    UUID fileId = file.getId();
    List<ConversationEntity> convs = conversations.findByFileIdAndIp(fileId, ip);
    List<HostTtlWindowEntity> ttls = ttlWindows.findByFileIdAndIp(fileId, ip);
    List<WindowsLogonEntity> signIns = logons.findByFileIdAndIpOrderByFirstSeenAscIdAsc(fileId, ip);
    HostClassificationEntity address = hostClassifications.findFirstByFileIdAndIpOrderByIdAsc(fileId, ip).orElse(null);
    Set<String> roles = roles(address);
    // Devices on different networks that share the range (#462): which network a conversation was
    // on is told by that side's MAC, so each network's MACs decide what's whose.
    boolean byNetwork = occ.stream().anyMatch(o -> o.getSegmentKey() != null);
    Map<String, Set<String>> macsBySegment =
        byNetwork ? networks.of(fileId).macsBySegment() : Map.of();
    List<com.tracepcap.analysis.entity.LinkAnnouncementEntity> announced =
        linkAnnouncements.findByFileIdAndIpOrderByProtocolAscIdAsc(fileId, ip);
    List<ClassificationHint> addressVotes = RuleVoteRescoreService.boardOf(address == null ? new HostClassificationEntity() : address).ruleVotes();

    for (IpOccupancyEntity o : occ) {
      List<PcapParserService.ConversationInfo> mine = new ArrayList<>();
      Set<String> rulesSeen = new HashSet<>();
      Set<String> netMacs = o.getSegmentKey() == null ? null : macsBySegment.getOrDefault(o.getSegmentKey(), Set.of());
      for (ConversationEntity c : convs) {
        if (netMacs != null ? !onNetwork(c, ip, netMacs, o.getIdx() == 0) : !within(c.getStartTime(), o)) continue;
        mine.add(toInfo(c));
        if (c.getCustomSignatures() != null) rulesSeen.addAll(Arrays.asList(c.getCustomSignatures()));
      }
      List<ClassificationHint> votes = addressVotes.stream().filter(v -> rulesSeen.contains(v.source())).toList();
      List<WindowsIdentityResolverService.Claim> claims = new ArrayList<>();
      String user = null;
      int userSeen = -1;
      for (WindowsLogonEntity l : signIns) {
        // A sign-in records no MAC, so on a shared address it can't be placed on one network.
        if (netMacs != null) break;
        if (!within(l.getFirstSeen(), o) || "CUSTOM".equals(l.getFolderKind())) continue;
        claims.add(new WindowsIdentityResolverService.Claim(ip, l.getUsername(), l.getSource()));
        if (l.getSeenCount() > userSeen) {
          user = l.getUsername();
          userSeen = l.getSeenCount();
        }
      }
      Integer ttl =
          ttlFor(netMacs == null ? ttls : ttls.stream().filter(w -> w.getMac() != null && netMacs.contains(w.getMac())).toList(), o);

      Map<String, Integer> ttlMap = new LinkedHashMap<>();
      if (ttl != null) ttlMap.put(ip, ttl);
      Map<String, String> macMap = new LinkedHashMap<>();
      if (o.getMac() != null) macMap.put(ip, o.getMac());
      Map<String, HostnameResolverService.ResolvedHostname> names = new LinkedHashMap<>();
      if (o.getHostname() != null) names.put(ip, new HostnameResolverService.ResolvedHostname(o.getHostname(), HostnameResolverService.SOURCE_DHCP));

      List<HostClassificationEntity> result =
          mine.isEmpty()
              ? List.of()
              : classifier.classify(
                  new HostClassifier.ClassificationRequest(
                      file,
                      mine,
                      ttlMap,
                      macMap,
                      votes.isEmpty() ? Map.of() : Map.of(ip, votes),
                      names,
                      roles.isEmpty() ? Map.of() : Map.of(ip, roles),
                      claims.isEmpty() ? Map.of() : Map.of(ip, claims),
                      null,
                      announcedVotes(ip, o, announced, occ.size() == 1)));
      HostClassificationEntity h = result.stream().filter(r -> ip.equals(r.getIp())).findFirst().orElse(null);
      o.setConversationCount((long) mine.size());
      o.setTtl(ttl);
      o.setLoggedInUser(user);
      if (h == null) {
        o.setDeviceType(null);
        o.setConfidence(null);
        o.setWinnerScore(null);
        o.setWinnerReasons(null);
        o.setRunnerUpType(null);
        o.setRunnerUpScore(null);
        o.setRunnerUpReasons(null);
        o.setManufacturer(null);
        continue;
      }
      o.setDeviceType(h.getDeviceType());
      o.setConfidence(h.getConfidence());
      o.setWinnerScore(h.getWinnerScore());
      o.setWinnerReasons(h.getWinnerReasons());
      o.setRunnerUpType(h.getRunnerUpType());
      o.setRunnerUpScore(h.getRunnerUpScore());
      o.setRunnerUpReasons(h.getRunnerUpReasons());
      o.setManufacturer(h.getManufacturer());
    }
    occupancies.saveAll(occ);
  }

  /**
   * Whether a conversation was on a network (#462): the MAC on {@code ip}'s side is one of the
   * network's. A side with no MAC recorded counts for the first network's device.
   */
  static boolean onNetwork(ConversationEntity c, String ip, Set<String> netMacs, boolean first) {
    String mac = ip.equals(c.getSrcIp()) ? c.getSrcMac() : ip.equals(c.getDstIp()) ? c.getDstMac() : null;
    if (mac == null) return first;
    return netMacs.contains(mac.toLowerCase());
  }

  /** Whether {@code t} falls in the occupancy's [startsAt, endsAt); an unknown time counts for the first. */
  static boolean within(LocalDateTime t, IpOccupancyEntity o) {
    if (t == null) return o.getStartsAt() == null;
    return (o.getStartsAt() == null || !t.isBefore(o.getStartsAt())) && (o.getEndsAt() == null || t.isBefore(o.getEndsAt()));
  }

  /**
   * The TTL the address sent with during the occupancy: of the TTLs whose window overlaps it, the
   * one first seen inside it with the most packets, else the overlapping one with the most packets.
   */
  static Integer ttlFor(List<HostTtlWindowEntity> windows, IpOccupancyEntity o) {
    HostTtlWindowEntity inside = null;
    HostTtlWindowEntity overlapping = null;
    for (HostTtlWindowEntity w : windows) {
      boolean overlaps =
          (o.getEndsAt() == null || w.getFirstSeen().isBefore(o.getEndsAt()))
              && (o.getStartsAt() == null || !w.getLastSeen().isBefore(o.getStartsAt()));
      if (!overlaps) continue;
      if (within(w.getFirstSeen(), o) && (inside == null || w.getPackets() > inside.getPackets())) inside = w;
      if (overlapping == null || w.getPackets() > overlapping.getPackets()) overlapping = w;
    }
    HostTtlWindowEntity pick = inside != null ? inside : overlapping;
    return pick == null ? null : pick.getTtl();
  }

  private static Set<String> roles(HostClassificationEntity address) {
    Set<String> out = new HashSet<>();
    if (address == null || address.getServiceRoles() == null || address.getServiceRoles().isBlank()) return out;
    for (String r : address.getServiceRoles().split(",")) if (!r.isBlank()) out.add(r.trim());
    return out;
  }

  /** The fields the classifier reads, from the stored conversation. */
  static PcapParserService.ConversationInfo toInfo(ConversationEntity c) {
    PcapParserService.ConversationInfo i = new PcapParserService.ConversationInfo();
    i.setSrcIp(c.getSrcIp());
    i.setSrcPort(c.getSrcPort());
    i.setDstIp(c.getDstIp());
    i.setDstPort(c.getDstPort());
    i.setInitiatorIp(c.getInitiatorIp());
    i.setInitiatorPort(c.getInitiatorPort());
    i.setProtocol(c.getProtocol());
    i.setTransport(c.getTransport());
    // Classification reads nDPI's name, not one a detection rule gave (#358).
    i.setAppName(c.getAppNamedBy() != null ? c.getNdpiAppName() : c.getAppName());
    i.setTsharkProtocol(c.getTsharkProtocol());
    i.setCategory(c.getCategory());
    i.setHostname(c.getHostname());
    i.setPacketCount(c.getPacketCount());
    i.setTotalBytes(c.getTotalBytes());
    i.setStartTime(c.getStartTime());
    i.setEndTime(c.getEndTime());
    if (c.getCustomSignatures() != null) i.setCustomSignatures(new ArrayList<>(Arrays.asList(c.getCustomSignatures())));
    return i;
  }
}
