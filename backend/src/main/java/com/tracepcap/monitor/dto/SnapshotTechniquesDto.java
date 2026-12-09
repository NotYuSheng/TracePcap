package com.tracepcap.monitor.dto;

import java.util.List;
import java.util.UUID;

/**
 * One snapshot's MITRE ATT&amp;CK techniques (#1482), for the network page's tactic × snapshot grid.
 *
 * @param read false when its capture's techniques couldn't be read
 */
public record SnapshotTechniquesDto(UUID snapshotId, int snapshotOrder, boolean read, List<TechniqueDto> techniques) {

  /**
   * A technique on this snapshot.
   *
   * @param firstSeen no earlier snapshot of the network showed it
   */
  public record TechniqueDto(String techniqueId, String techniqueName, List<String> tacticIds, boolean firstSeen) {}
}
