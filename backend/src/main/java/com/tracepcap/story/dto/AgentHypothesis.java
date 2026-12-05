package com.tracepcap.story.dto;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/** What the story's investigating agent concluded about one hypothesis, after testing it (#622). */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class AgentHypothesis {
  private String hypothesis;
  /** SUPPORTED, REFUTED or OPEN (the tools couldn't settle it). */
  private String status;
  /** HIGH, MEDIUM or LOW. */
  private String confidence;
  /** What the tools showed, in the model's words. */
  private String evidence;
}
