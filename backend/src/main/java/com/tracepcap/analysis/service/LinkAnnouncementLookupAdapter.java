package com.tracepcap.analysis.service;

import com.tracepcap.analysis.entity.LinkAnnouncementEntity;
import com.tracepcap.analysis.repository.LinkAnnouncementRepository;
import com.tracepcap.analysis.spi.LinkAnnouncementLookup;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

@Component
@RequiredArgsConstructor
public class LinkAnnouncementLookupAdapter implements LinkAnnouncementLookup {

  private final LinkAnnouncementRepository repository;

  @Override
  @Transactional(readOnly = true)
  public List<LinkAnnouncement> announcementsFor(UUID fileId, String ip) {
    return repository.findByFileIdAndIpOrderByProtocolAscIdAsc(fileId, ip).stream()
        .map(LinkAnnouncementLookupAdapter::toAnnouncement)
        .toList();
  }

  @Override
  @Transactional(readOnly = true)
  public Map<String, List<LinkAnnouncement>> announcementsByIp(UUID fileId) {
    Map<String, List<LinkAnnouncement>> out = new java.util.LinkedHashMap<>();
    for (LinkAnnouncementEntity e : repository.findByFileIdOrderByIpAscProtocolAscIdAsc(fileId)) {
      if (e.getIp() == null) continue;
      out.computeIfAbsent(e.getIp(), k -> new java.util.ArrayList<>()).add(toAnnouncement(e));
    }
    return out;
  }

  static LinkAnnouncement toAnnouncement(LinkAnnouncementEntity e) {
    return new LinkAnnouncement(
        e.getProtocol(),
        e.getMatchedBy(),
        e.getMac(),
        e.getSystemName(),
        e.getDescription(),
        e.getPlatform(),
        e.getSoftware(),
        e.getPortId(),
        e.getPortDescription(),
        split(e.getManagementAddresses()),
        e.getNativeVlan(),
        split(e.getCapabilities()),
        e.getFirstSeen(),
        e.getLastSeen(),
        e.getSeenCount(),
        e.getStpRoot());
  }

  /**
   * One announcement is stored once per host it was placed on, so each bridge (MAC and VLAN) is
   * counted once; where a VLAN's bridges disagree (mid-convergence), the root most of them name.
   */
  @Override
  @Transactional(readOnly = true)
  public List<SpanningTreeRoot> spanningTreeRoots(UUID fileId) {
    Map<Integer, Map<String, java.util.Set<String>>> bridgesByVlan = new java.util.HashMap<>();
    for (LinkAnnouncementEntity e : repository.findByFileIdAndProtocol(fileId, LinkAnnouncementResolverService.STP)) {
      if (e.getStpRoot() == null) continue;
      bridgesByVlan.computeIfAbsent(e.getNativeVlan(), v -> new java.util.TreeMap<>())
          .computeIfAbsent(e.getStpRoot(), r -> new java.util.HashSet<>())
          .add(e.getMac());
    }
    List<SpanningTreeRoot> out = new java.util.ArrayList<>();
    bridgesByVlan.forEach((vlan, roots) -> roots.entrySet().stream()
        .max(java.util.Comparator.comparingInt((Map.Entry<String, java.util.Set<String>> r) -> r.getValue().size())
            .thenComparing(Map.Entry::getKey, java.util.Comparator.reverseOrder()))
        .ifPresent(r -> out.add(new SpanningTreeRoot(vlan, r.getKey(), r.getValue().size()))));
    out.sort(java.util.Comparator.comparing(SpanningTreeRoot::vlan, java.util.Comparator.nullsFirst(Integer::compare)));
    return out;
  }

  private static List<String> split(String joined) {
    return joined == null || joined.isBlank() ? List.of() : Arrays.asList(joined.split(","));
  }
}
