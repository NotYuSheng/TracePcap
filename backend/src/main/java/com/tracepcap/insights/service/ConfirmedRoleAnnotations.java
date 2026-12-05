package com.tracepcap.insights.service;

import com.tracepcap.insights.repository.NodeRoleRepository;
import com.tracepcap.story.spi.AnalystAnnotationSource;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/**
 * The roles an analyst confirmed on this capture's hosts (#625). Roles the model suggested and
 * nobody confirmed are left out: feeding the model its own guesses back as ground truth would make
 * them self-reinforcing (#507).
 */
@Component
@Order(1)
@RequiredArgsConstructor
class ConfirmedRoleAnnotations implements AnalystAnnotationSource {

  private final NodeRoleRepository roles;

  @Override
  public List<AnalystAnnotation> annotationsFor(UUID fileId) {
    return roles.findByFileIdAndConfirmedByHumanTrue(fileId).stream()
        .filter(r -> r.getRoleLabel() != null && !r.getRoleLabel().isBlank())
        .map(r -> new AnalystAnnotation(
            "role",
            r.getEntityKey(),
            r.getRoleLabel()
                + (r.getRoleDescription() == null || r.getRoleDescription().isBlank() ? "" : ": " + r.getRoleDescription()),
            r.getConfirmedBy(),
            r.getStaleSince() != null))
        .toList();
  }
}
