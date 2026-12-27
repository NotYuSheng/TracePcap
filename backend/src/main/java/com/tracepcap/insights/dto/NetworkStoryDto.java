package com.tracepcap.insights.dto;

import java.time.LocalDateTime;
import java.util.Map;
import java.util.UUID;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/**
 * A network's story over a range of its captures: the Analysis story's format (headline,
 * narrative, highlights, timeline, suggestedQuestions) plus the network's correlations of
 * analyst-recorded external events with changes, and the investigation that informed it
 * (agentSteps, agentHypotheses, agentStopped), all in {@code story}.
 */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class NetworkStoryDto {
  private UUID id;
  private UUID networkId;
  /** The range's first and last capture; null when one has since been removed. */
  private UUID fromSnapshotId;
  private UUID toSnapshotId;
  /** Their numbers in the network today, from 1; null when removed. */
  private Integer fromNumber;
  private Integer toNumber;
  /** How many captures the range held when written: fewer than the network has now means it's out of date. */
  private int snapshotCount;
  private LocalDateTime generatedAt;
  private String status;
  private String errorMessage;
  private String modelUsed;
  private String audience;
  private String focus;
  private Map<String, Object> story;
}
