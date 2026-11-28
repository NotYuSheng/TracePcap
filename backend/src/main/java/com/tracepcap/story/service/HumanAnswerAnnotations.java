package com.tracepcap.story.service;

import com.tracepcap.common.adjudication.HumanOverrideRepository;
import com.tracepcap.common.adjudication.ManualEvidenceRepository;
import com.tracepcap.story.spi.AnalystAnnotationSource;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

/**
 * The answers analysts set ("this host is a printer", "the vantage point is the gateway") and the
 * evidence they added, for any question (#625). Shared vocabulary in {@code common/adjudication}.
 */
@Component
@RequiredArgsConstructor
class HumanAnswerAnnotations implements AnalystAnnotationSource {

  private final HumanOverrideRepository overrides;
  private final ManualEvidenceRepository evidence;

  @Override
  public List<AnalystAnnotation> annotationsFor(UUID fileId) {
    List<AnalystAnnotation> out = new ArrayList<>();
    for (var o : overrides.findByFileIdOrderByIdAsc(fileId)) {
      String text = o.getQuestion() + " = " + o.getLabel()
          + (o.getRationale() == null || o.getRationale().isBlank() ? "" : " (" + o.getRationale() + ")");
      out.add(new AnalystAnnotation("answer", o.getEntityKey(), text, o.getActor(), o.getStaleSince() != null));
    }
    for (var e : evidence.findByFileIdOrderByCreatedAtAsc(fileId)) {
      String text = e.getQuestion() + ": evidence for " + e.getLabel() + " (weight " + e.getWeight() + ")"
          + (e.getReason() == null || e.getReason().isBlank() ? "" : ": " + e.getReason());
      out.add(new AnalystAnnotation("evidence", e.getEntityKey(), text, e.getActor(), false));
    }
    return out;
  }
}
