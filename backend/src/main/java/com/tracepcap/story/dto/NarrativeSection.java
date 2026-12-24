package com.tracepcap.story.dto;

import java.util.List;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

/** Narrative section in a story */
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class NarrativeSection {
  private String title;
  private String content;
  private SectionType type;
  private RelatedData relatedData;

  /** The section's point in one sentence, shown above its detail; null on older stories. */
  private String lede;

  /** Up to three numbers the section rests on, each a short label ("246 exploit alerts"). */
  private List<String> keyFacts;

  /** How serious what the section describes is; null when the model didn't say. */
  private StoryTimelineEvent.EventType severity;

  /**
   * The MITRE ATT&CK ids the section describes (#1479): tactic ids ({@code TA0011}) and technique
   * ids ({@code T1571}), only ones the capture's tags gave the writer; null on older stories.
   */
  private List<String> attack;

  public enum SectionType {
    summary,
    detail,
    anomaly,
    conclusion
  }

  @Data
  @Builder
  @NoArgsConstructor
  @AllArgsConstructor
  public static class RelatedData {
    private List<String> packets;
    private List<String> conversations;
    private List<String> hosts;
  }
}
