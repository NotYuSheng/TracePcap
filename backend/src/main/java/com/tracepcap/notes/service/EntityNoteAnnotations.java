package com.tracepcap.notes.service;

import com.tracepcap.analysis.spi.HostClassificationLookup;
import com.tracepcap.notes.entity.EntityNoteEntity;
import com.tracepcap.notes.repository.EntityNoteRepository;
import com.tracepcap.story.spi.AnalystAnnotationSource;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/**
 * Analysts' notes on the hosts in this capture (#625). A note is kept per address ({@code IP}) or
 * device ({@code DEVICE}, by MAC), across captures; the ones whose host is in this capture are
 * found with two batched lookups, not one query per note.
 */
@Component
@Order(3)
@RequiredArgsConstructor
class EntityNoteAnnotations implements AnalystAnnotationSource {

  private final EntityNoteRepository notes;
  private final HostClassificationLookup hosts;

  @Override
  public List<AnalystAnnotation> annotationsFor(UUID fileId) {
    List<EntityNoteEntity> all = notes.findByEntityTypeIn(List.of("IP", "DEVICE")).stream()
        .filter(n -> n.getNote() != null && !n.getNote().isBlank())
        .toList();
    if (all.isEmpty()) return List.of();
    Set<String> ips = hosts.presentIps(fileId,
        all.stream().filter(n -> "IP".equals(n.getEntityType())).map(EntityNoteEntity::getEntityKey).toList());
    Set<String> macs = hosts.presentMacs(fileId,
        all.stream().filter(n -> "DEVICE".equals(n.getEntityType())).map(EntityNoteEntity::getEntityKey).toList());
    return all.stream()
        .filter(n -> "IP".equals(n.getEntityType())
            ? ips.contains(n.getEntityKey())
            : macs.contains(n.getEntityKey().toLowerCase(Locale.ROOT)))
        .map(n -> new AnalystAnnotation("note", n.getEntityKey(), n.getNote(), null, false))
        .toList();
  }
}
