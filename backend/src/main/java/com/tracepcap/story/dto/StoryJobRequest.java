package com.tracepcap.story.dto;

import java.util.UUID;
import lombok.Data;
import lombok.NoArgsConstructor;

/** Options for writing a capture's story in the background; all optional. */
@Data
@NoArgsConstructor
public class StoryJobRequest {
  /** Anything the LLM can't see in the capture. */
  private String additionalContext;
  /** A prompt cut down by hand, after the last one was too big for the model. */
  private String customPrompt;
  /** Max findings in the prompt (default 20). */
  private Integer maxFindings;
  /** Max protocol risk matrix rows in the prompt (default 15). */
  private Integer maxRiskMatrix;
  /** The network the capture is viewed in (#925): its detection rules apply too. */
  private UUID networkId;

  /**
   * For evaluation only (#624): agent tools to hold back for this run, by name (e.g. {@code
   * ids_alerts}), or {@code *} for all of them (the two-phase chain, no agent), to measure what
   * each adds. Unknown names are ignored; null or empty offers all. A run with tools held back is
   * returned in the job and never kept as the file's story.
   */
  @jakarta.validation.constraints.Size(max = 20)
  private java.util.List<@jakarta.validation.constraints.Size(max = 64) String> withoutTools;
}
