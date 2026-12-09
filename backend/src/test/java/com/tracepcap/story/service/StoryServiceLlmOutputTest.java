package com.tracepcap.story.service;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracepcap.common.exception.LlmException;
import com.tracepcap.story.dto.NarrativeSection;
import com.tracepcap.story.dto.StoryResponse;
import com.tracepcap.story.dto.StoryTimelineEvent;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

/** A story the model garbled must reach the user as an LLM failure, not an unexpected error. */
class StoryServiceLlmOutputTest {

  private final StoryService service =
      new StoryService(
          null, null, null, null, null, null, null, new ObjectMapper(), null, null, null, null, null,
          null, null, null, null, List.of(), null, null);

  private StoryResponse parse(String content) {
    return parse(content, java.util.Set.of());
  }

  private StoryResponse parse(String content, java.util.Set<String> givenAttack) {
    return ReflectionTestUtils.invokeMethod(
        service, "parseStoryContent", content, UUID.randomUUID(), UUID.randomUUID(), givenAttack);
  }

  /** A section keeps only the ATT&CK ids the prompt gave the writer (#1479). */
  @Test
  void aSectionKeepsOnlyTheAttackIdsItWasGiven() {
    StoryResponse r = parse("""
        {"headline": "h", "narrative": [
          {"title": "C2", "content": "c", "type": "detail", "attack": ["TA0011", "T1571", "T1059", "T9999", " TA0011 "]},
          {"title": "Other", "content": "c", "type": "detail", "attack": ["T1059"]},
          {"title": "None", "content": "c", "type": "detail"}
        ]}""", java.util.Set.of("TA0011", "T1571"));
    assertThat(r.getNarrative().get(0).getAttack()).containsExactly("TA0011", "T1571");
    // An id the writer wasn't given is dropped.
    assertThat(r.getNarrative().get(1).getAttack()).isNull();
    assertThat(r.getNarrative().get(2).getAttack()).isNull();
  }

  @Test
  void unreadableStoryIsAnLlmFailure() {
    assertThatThrownBy(() -> parse("this is not a story"))
        .isInstanceOf(LlmException.class)
        .hasFieldOrPropertyWithValue("errorCode", LlmException.ErrorCode.LLM_BAD_RESPONSE)
        .hasMessageContaining("could not be read");
  }

  @Test
  void blankStoryIsAnLlmFailure() {
    assertThatThrownBy(() -> parse("   "))
        .isInstanceOf(LlmException.class)
        .hasFieldOrPropertyWithValue("errorCode", LlmException.ErrorCode.LLM_BAD_RESPONSE);
  }

  @Test
  void timelineTimesUseTheCapturesStoredClockAndNullIsNoTime() {
    StoryResponse story =
        parse(
            """
            {"narrative": [{"title": "S", "content": "c", "type": "summary"}],
             "timeline": [
               {"timestamp": "2020-07-07T18:26:00", "title": "local"},
               {"timestamp": "2020-07-07 18:26:00 +08:00", "title": "offset"},
               {"timestamp": 1594146360, "title": "seconds"},
               {"timestamp": null, "title": "none"},
               {"timestamp": "around six", "title": "garbled"}]}
            """);
    List<Long> times = story.getTimeline().stream().map(StoryTimelineEvent::getTimestamp).toList();
    // Without a zone, a time is in the server's zone, which is how capture times are stored.
    long local =
        com.tracepcap.common.time.ServerTime.toEpochMilli(
            java.time.LocalDateTime.parse("2020-07-07T18:26:00"));
    long sgt = java.time.Instant.parse("2020-07-07T10:26:00Z").toEpochMilli();
    assertThat(times).containsExactly(local, sgt, 1_594_146_360_000L, null, null);
  }

  @Test
  void aTimeWithoutAZoneIsReadInTheCaptureZone() {
    // Stored times, and so the prompt's, are UTC (#1403)
    assertThat(StoryService.eventTime("2020-07-07T09:46:33"))
        .isEqualTo(java.time.Instant.parse("2020-07-07T09:46:33Z").toEpochMilli());
    assertThat(StoryService.eventTime("2020-07-07 17:46:33 +08:00"))
        .isEqualTo(java.time.Instant.parse("2020-07-07T09:46:33Z").toEpochMilli());
    // The prompt says its times are UTC, and a model may write so in the timestamp (#1413 review)
    assertThat(StoryService.eventTime("2020-07-07T09:46:33 UTC"))
        .isEqualTo(java.time.Instant.parse("2020-07-07T09:46:33Z").toEpochMilli());
  }

  @Test
  void headlineLedeKeyFactsAndSeverityAreReadAndOptional() {
    StoryResponse story =
        parse(
            """
            {"headline": "  One host exploited the F5 interface.  ",
             "narrative": [
               {"title": "A", "lede": "It was an exploit.", "content": "c", "type": "detail",
                "severity": "critical", "keyFacts": ["246 exploit alerts", "", "9 M2", "34 Zmap", "extra"]},
               {"title": "B", "content": "c", "type": "detail"}]}
            """);
    assertThat(story.getHeadline()).isEqualTo("One host exploited the F5 interface.");
    NarrativeSection a = story.getNarrative().get(0);
    assertThat(a.getLede()).isEqualTo("It was an exploit.");
    assertThat(a.getSeverity()).isEqualTo(StoryTimelineEvent.EventType.critical);
    assertThat(a.getKeyFacts()).containsExactly("246 exploit alerts", "9 M2", "34 Zmap");
    NarrativeSection b = story.getNarrative().get(1);
    assertThat(b.getLede()).isNull();
    assertThat(b.getSeverity()).isNull();
    assertThat(b.getKeyFacts()).isEmpty();
  }

  /** A null among a section's ids is dropped, not a failed story. */
  @Test
  void aNullAttackIdIsDroppedNotFatal() {
    StoryResponse r = parse("""
        {"headline": "h", "narrative": [
          {"title": "C2", "content": "c", "type": "detail", "attack": [null, "TA0011", null]}
        ]}""", java.util.Set.of("TA0011"));
    assertThat(r.getNarrative().get(0).getAttack()).containsExactly("TA0011");
  }
}
