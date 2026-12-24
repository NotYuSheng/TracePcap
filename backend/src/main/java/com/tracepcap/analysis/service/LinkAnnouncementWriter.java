package com.tracepcap.analysis.service;

import com.tracepcap.analysis.entity.LinkAnnouncementEntity;
import com.tracepcap.analysis.repository.LinkAnnouncementRepository;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Persists a file's LLDP/CDP announcements (#1459). Same contract as {@link WindowsLogonWriter}:
 * REQUIRES_NEW so a failure rolls back only this write, and the caller catches it.
 */
@Service
@RequiredArgsConstructor
public class LinkAnnouncementWriter {

  private final LinkAnnouncementRepository repository;

  /** Regenerates this file's announcements (re-analysis re-derives the same ones). */
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public void replaceForFile(UUID fileId, List<LinkAnnouncementResolverService.Placed> placed) {
    repository.deleteByFileId(fileId);
    if (placed.isEmpty()) return;
    repository.saveAll(
        placed.stream()
            .map(
                p -> {
                  LinkAnnouncementResolverService.Announcement a = p.announcement();
                  return LinkAnnouncementEntity.builder()
                      .fileId(fileId)
                      .ip(p.ip())
                      .matchedBy(p.matchedBy())
                      .protocol(a.protocol())
                      .mac(a.mac())
                      .chassisId(a.chassisId())
                      .systemName(a.systemName())
                      .description(a.description())
                      .platform(a.platform())
                      .software(a.software())
                      .portId(a.portId())
                      .portDescription(a.portDescription())
                      .managementAddresses(
                          a.managementAddresses().isEmpty() ? null : String.join(",", a.managementAddresses()))
                      .nativeVlan(a.nativeVlan())
                      .capabilities(a.capabilities().isEmpty() ? null : String.join(",", a.capabilities()))
                      .firstSeen(a.firstSeen())
                      .lastSeen(a.lastSeen())
                      .seenCount(a.count())
                      .stpRoot(a.stpRoot())
                      .build();
                })
            .toList());
  }
}
