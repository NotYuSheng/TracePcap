package com.tracepcap.analysis.service;

import com.tracepcap.analysis.entity.LinkAnnouncementEntity;
import com.tracepcap.analysis.repository.LinkAnnouncementRepository;
import com.tracepcap.analysis.spi.LinkAnnouncementLookup;
import java.util.Arrays;
import java.util.List;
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
        e.getSeenCount());
  }

  private static List<String> split(String joined) {
    return joined == null || joined.isBlank() ? List.of() : Arrays.asList(joined.split(","));
  }
}
