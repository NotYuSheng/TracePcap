package com.tracepcap.analysis.service;

import com.tracepcap.analysis.entity.HostServiceAnnouncementEntity;
import com.tracepcap.analysis.repository.HostServiceAnnouncementRepository;
import com.tracepcap.analysis.spi.ServiceAnnouncementLookup;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Persists and reads what devices announced (#1458, #343, #1460). The write is REQUIRES_NEW so a
 * failure rolls back only this write, and the caller catches it.
 */
@Service
@RequiredArgsConstructor
public class ServiceAnnouncementStore implements ServiceAnnouncementLookup {

  private final HostServiceAnnouncementRepository repository;

  /** Regenerates this file's announcements (re-analysis re-derives the same ones). */
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public void replaceForFile(UUID fileId, List<ServiceAnnouncementResolverService.Announcement> announcements) {
    repository.deleteByFileId(fileId);
    if (announcements.isEmpty()) return;
    repository.saveAll(announcements.stream()
        .map(a -> HostServiceAnnouncementEntity.builder()
            .fileId(fileId).ip(a.ip()).protocol(a.protocol()).kind(a.kind())
            .model(cut(a.model(), 120)).name(cut(a.name(), 120))
            .services(cut(String.join(",", a.services()), 2000)).details(a.details()).seen(a.count())
            .build())
        .toList());
  }

  @Override
  @Transactional(readOnly = true)
  public List<ServiceAnnouncement> announcementsFor(UUID fileId, String ip) {
    return repository.findByFileIdAndIpOrderByProtocolAsc(fileId, ip).stream()
        .map(ServiceAnnouncementStore::toAnnouncement)
        .toList();
  }

  @Override
  @Transactional(readOnly = true)
  public List<HostAnnouncement> announcementsByProtocol(UUID fileId, String protocol) {
    return repository.findByFileIdAndProtocolIn(fileId, List.of(protocol)).stream()
        .map(e -> new HostAnnouncement(e.getIp(), toAnnouncement(e)))
        .toList();
  }

  private static ServiceAnnouncement toAnnouncement(HostServiceAnnouncementEntity e) {
    return new ServiceAnnouncement(e.getProtocol(), e.getKind(), e.getModel(), e.getName(),
        e.getServices() == null || e.getServices().isBlank() ? List.of() : Arrays.asList(e.getServices().split(",")),
        e.getDetails() == null ? Map.of() : e.getDetails(), e.getSeen());
  }

  private static String cut(String s, int max) {
    return s == null || s.length() <= max ? s : s.substring(0, max);
  }

  @Override
  @Transactional(readOnly = true)
  public List<Router> routers(UUID fileId) {
    return repository.findByFileIdAndProtocolIn(fileId, List.of("OSPF", "EIGRP")).stream()
        .map(e -> new Router(e.getIp(), e.getProtocol(),
            e.getDetails() == null ? null : e.getDetails().get("router-id")))
        .distinct()
        .toList();
  }
}
