package com.tracepcap.story.service;

import com.tracepcap.common.adjudication.HumanOverrideRepository;
import com.tracepcap.story.spi.AnalystAnnotationSource;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/**
 * The answers analysts set ("this host is a printer", "the vantage point is the gateway"), for any
 * question (#625): the newest first, at most as many as a prompt carries.
 */
@Component
@Order(2)
@RequiredArgsConstructor
class HumanAnswerAnnotations implements AnalystAnnotationSource {

  private final HumanOverrideRepository overrides;

  @Override
  public List<AnalystAnnotation> annotationsFor(UUID fileId) {
    return overrides.findFirst50ByFileIdOrderByUpdatedAtDesc(fileId).stream()
        .map(o -> new AnalystAnnotation(
            "answer",
            o.getEntityKey(),
            o.getQuestion() + " = " + o.getLabel()
                + (o.getRationale() == null || o.getRationale().isBlank() ? "" : " (" + o.getRationale() + ")"),
            o.getActor(),
            o.getStaleSince() != null))
        .toList();
  }
}
