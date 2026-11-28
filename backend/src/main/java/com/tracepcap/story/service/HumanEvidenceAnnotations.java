package com.tracepcap.story.service;

import com.tracepcap.common.adjudication.ManualEvidenceRepository;
import com.tracepcap.story.spi.AnalystAnnotationSource;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/**
 * Evidence analysts added toward an answer (#625): last in the prompt's order, so a capture with a
 * lot of it can't push confirmed roles and answers out. The newest first, bounded.
 */
@Component
@Order(4)
@RequiredArgsConstructor
class HumanEvidenceAnnotations implements AnalystAnnotationSource {

  private final ManualEvidenceRepository evidence;

  @Override
  public List<AnalystAnnotation> annotationsFor(UUID fileId) {
    return evidence.findFirst50ByFileIdOrderByCreatedAtDesc(fileId).stream()
        .map(e -> new AnalystAnnotation(
            "evidence",
            e.getEntityKey(),
            e.getQuestion() + ": evidence for " + e.getLabel() + " (weight " + e.getWeight() + ")"
                + (e.getReason() == null || e.getReason().isBlank() ? "" : ": " + e.getReason()),
            e.getActor(),
            false))
        .toList();
  }
}
