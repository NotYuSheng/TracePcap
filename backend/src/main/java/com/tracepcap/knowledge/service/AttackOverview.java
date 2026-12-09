package com.tracepcap.knowledge.service;

import com.tracepcap.knowledge.spi.Category;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

/**
 * Each ATT&amp;CK tactic's status on a capture, with its techniques (#1480): the activity categories
 * of the investigation, for the report and the Navigator export, which want only that.
 */
@Service
@RequiredArgsConstructor
public class AttackOverview {

  private final InvestigationOrchestrator investigation;
  private final CategoryCoverage coverage;
  private final CaptureContextService context;
  private final HoneypotRoleService honeypots;

  /** The 14 tactics in matrix order, each with its status and techniques. */
  public List<CategoryCoverage.CategoryStatus> tactics(UUID fileId) {
    var report = investigation.investigate(fileId);
    return coverage.coverage(fileId, report, context.forFile(fileId), honeypots.forFile(fileId)).stream()
        .filter(s -> s.category().axis() == Category.Axis.ACTIVITY)
        .toList();
  }
}
