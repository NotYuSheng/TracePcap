package com.tracepcap.monitor.dto;

import java.util.List;
import java.util.UUID;

/**
 * One snapshot's MITRE ATT&amp;CK techniques (#1482), for the network page's tactic × snapshot grid.
 *
 * @param state {@code READ}; {@code PENDING} while its capture is being read; {@code FAILED} when
 *     it couldn't be
 */
public record SnapshotTechniquesDto(UUID snapshotId, int snapshotOrder, String state, List<TechniqueDto> techniques) {

  /**
   * A technique on this snapshot.
   *
   * @param firstSeen no earlier snapshot of the network showed it; null when that isn't known,
   *     because an earlier snapshot's techniques aren't read
   */
  public record TechniqueDto(String techniqueId, String techniqueName, List<String> tacticIds, Boolean firstSeen) {}
}
