package com.tracepcap.monitor.spi;

import java.util.List;
import java.util.UUID;

/**
 * The MITRE ATT&amp;CK techniques a capture shows (#1482), for Monitor's new-technique event.
 * Implemented by the knowledge module, which owns the tagging; Monitor depends only on this port.
 */
public interface CaptureTechniques {

  /**
   * One technique, with the tactics it was tagged under on this capture.
   *
   * @param name null when no source named it (a detection rule gives only the id)
   */
  record SeenTechnique(String techniqueId, List<String> tacticIds, String name) {}

  /** The capture's techniques after the analyst's calls; tactic-only tags are left out. */
  List<SeenTechnique> forFile(UUID fileId);
}
