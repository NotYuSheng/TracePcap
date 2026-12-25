package com.tracepcap.story.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracepcap.story.dto.StoryAggregates.AsnEntry;
import java.util.List;
import org.junit.jupiter.api.Test;

/** The narrator is told what kind of org each big destination is, and that it's approximate (#295). */
class StoryDestinationsPromptTest {

  private final StoryService service =
      new StoryService(
          null, null, null, null, null, null, null, new ObjectMapper(), null, null, null, null, null,
          null, null, null, null, List.of(), null, null);

  @Test
  void eachDestinationCarriesItsKind_andTheCaveat() {
    StringBuilder prompt = new StringBuilder();
    service.appendTopExternalDestinations(prompt, List.of(
        AsnEntry.builder().asn("AS14061").org("DigitalOcean, LLC").orgKind("HOSTING").country("US")
            .flowCount(12).pct(40.0).build(),
        AsnEntry.builder().asn("AS64500").org("Acme Widgets").country("SG").flowCount(3).pct(5.0).build()));
    assertThat(prompt.toString())
        .contains("### Top External Destinations")
        .contains("approximate")
        .contains("1. AS14061 DigitalOcean, LLC (US) [rentable hosting (VPS or datacentre)] — 12 flows, 40.0% of bytes")
        .contains("2. AS64500 Acme Widgets (SG) — 3 flows");
  }

  @Test
  void noDestinations_addsNothing() {
    StringBuilder prompt = new StringBuilder();
    service.appendTopExternalDestinations(prompt, List.of());
    assertThat(prompt).isEmpty();
  }

  @Test
  void aStoryWrittenBeforeOrgKinds_getsThemOnRead() {
    var story = new com.tracepcap.story.dto.StoryResponse();
    story.setAggregates(com.tracepcap.story.dto.StoryAggregates.builder()
        .topExternalAsns(new java.util.ArrayList<>(List.of(
            AsnEntry.builder().org("Hetzner Online GmbH").build(),
            AsnEntry.builder().org("Acme Widgets").build())))
        .build());
    StoryService.withOrgKinds(story);
    assertThat(story.getAggregates().getTopExternalAsns())
        .extracting(AsnEntry::getOrgKind).containsExactly("HOSTING", null);
  }
}
