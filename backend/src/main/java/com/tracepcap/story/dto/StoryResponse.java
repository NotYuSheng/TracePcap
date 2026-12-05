package com.tracepcap.story.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import java.util.List;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/** Story response DTO */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class StoryResponse {
  private String id;
  private String fileId;
  private Long generatedAt;
  /** The story's verdict in one sentence, shown as the page's headline; null on older stories. */
  private String headline;

  private List<NarrativeSection> narrative;
  private List<Highlight> highlights;
  private List<StoryTimelineEvent> timeline;
  private List<String> suggestedQuestions;

  /** Pre-computed aggregates over the full conversation dataset. Null for legacy cached stories. */
  @JsonInclude(JsonInclude.Include.NON_NULL)
  private StoryAggregates aggregates;

  /** Deterministic findings computed by the detector pipeline. Null for legacy cached stories. */
  @JsonInclude(JsonInclude.Include.NON_NULL)
  private List<Finding> findings;

  /** The network whose detection rules the story used (#925), or null for the shared rules only. */
  private String networkId;

  private String networkName;

  /**
   * LLM-directed investigation steps: hypotheses, queries, and retrieved conversation evidence.
   * Null for legacy cached stories.
   */
  @JsonInclude(JsonInclude.Include.NON_NULL)
  private List<InvestigationStep> investigationSteps;

  /** The investigating agent's tool steps (#622); null on stories from the fixed two-phase chain. */
  private List<com.tracepcap.story.chat.dto.ChatTurnDto.ChatStepDto> agentSteps;

  /** What the agent concluded about each hypothesis it tested (#622). */
  private List<AgentHypothesis> agentHypotheses;

  /** Why the agent stopped: answered, rounds, calls, time or error. */
  private String agentStopped;
}
