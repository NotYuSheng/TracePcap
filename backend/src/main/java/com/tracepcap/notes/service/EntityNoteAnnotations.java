package com.tracepcap.notes.service;

import com.tracepcap.analysis.spi.HostClassificationLookup;
import com.tracepcap.notes.repository.EntityNoteRepository;
import com.tracepcap.story.spi.AnalystAnnotationSource;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

/**
 * Analysts' notes on the hosts in this capture (#625). A note is kept per address or MAC, across
 * captures, so only those whose host is in this capture are given; checked one note at a time,
 * since there are few notes and a capture can have 200k hosts.
 */
@Component
@RequiredArgsConstructor
class EntityNoteAnnotations implements AnalystAnnotationSource {

  /** Notes checked against the capture, at most: notes are few, but each check is a query. */
  static final int MAX_NOTES = 200;

  private final EntityNoteRepository notes;
  private final HostClassificationLookup hosts;

  @Override
  public List<AnalystAnnotation> annotationsFor(UUID fileId) {
    return notes.findAll().stream()
        .filter(n -> n.getNote() != null && !n.getNote().isBlank())
        .limit(MAX_NOTES)
        .filter(n -> inCapture(fileId, n.getEntityType(), n.getEntityKey()))
        .map(n -> new AnalystAnnotation("note", n.getEntityKey(), n.getNote(), null, false))
        .toList();
  }

  private boolean inCapture(UUID fileId, String type, String key) {
    if ("MAC".equalsIgnoreCase(type)) return hosts.hostFactsByMac(fileId, key).isPresent();
    if ("IP".equalsIgnoreCase(type)) return hosts.hostFactsByIp(fileId, key).isPresent();
    return false;
  }
}
