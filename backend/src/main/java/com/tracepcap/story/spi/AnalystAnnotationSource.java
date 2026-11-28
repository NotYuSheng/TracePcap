package com.tracepcap.story.spi;

import java.util.List;
import java.util.UUID;

/**
 * What the analysts on a case have said about a capture (#625): confirmed roles, answers they set,
 * evidence they added, notes. The story and the capture chat read these so a confirmed answer isn't
 * re-derived from scratch, and contradicted, on the next run.
 *
 * <p>A port owned by {@code story}, implemented by the modules that keep the annotations
 * ({@code insights}, {@code notes}), so {@code story} depends on none of them. Read-only.
 */
public interface AnalystAnnotationSource {

  /** This capture's annotations from this source; never null. Machine suggestions are left out. */
  List<AnalystAnnotation> annotationsFor(UUID fileId);

  /**
   * One thing an analyst said.
   *
   * @param kind what it is, for the prompt: {@code role}, {@code answer}, {@code evidence},
   *     {@code note}
   * @param subject what it's about: an address, a MAC, or for a capture-wide answer the question
   * @param text what they said, as they said it (the prompt caps its length)
   * @param actor who said it, when recorded
   * @param stale the evidence has changed since they said it, so it may no longer hold
   */
  record AnalystAnnotation(String kind, String subject, String text, String actor, boolean stale) {}
}
