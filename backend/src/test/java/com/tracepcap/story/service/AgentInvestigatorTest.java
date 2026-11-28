package com.tracepcap.story.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracepcap.common.exception.LlmException;
import com.tracepcap.story.chat.ChatTool;
import com.tracepcap.story.chat.ChatToolRegistry;
import com.tracepcap.story.service.LlmClient.CallRequest;
import com.tracepcap.story.service.LlmClient.Reply;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** The story's investigation agent (#622): tests hypotheses with tools, reports, fails open. */
class AgentInvestigatorTest {

  /** A tool that answers "3 peers" for any host. */
  static class PeersTool implements ChatTool {
    int runs;
    @Override public String name() { return "get_host"; }
    @Override public String label() { return "Host"; }
    @Override public String summary() { return "a host"; }
    @Override public String example() { return "{}"; }
    @Override public LlmToolSpec spec() {
      return new LlmToolSpec(name(), "a host", LlmToolSpec.schema().property("ip", "string", "ip").build());
    }
    @Override public Result run(ChatToolContext ctx, com.fasterxml.jackson.databind.JsonNode args) {
      runs++;
      return new Result("3 peers", java.util.Map.of("peers", 3), null);
    }
  }

  private static AgentInvestigator investigator(LlmClient llm, ChatTool tool, int rounds, int calls) {
    return new AgentInvestigator(llm, new ChatToolRegistry(List.of(tool)), new ObjectMapper(), rounds, calls, 60);
  }

  private static Reply call(String id) {
    return new Reply(null, List.of(new CallRequest(id, "get_host", "{\"ip\":\"10.0.0.5\"}")), true);
  }

  private static final String FINAL = """
      {"hypotheses":[{"hypothesis":"10.0.0.5 scans the LAN","status":"supported","confidence":"high",
        "evidence":"3 peers"},{"hypothesis":"It beacons","status":"maybe","confidence":"??"}],
       "summary":"A scan."}""";

  @Test
  void testsWithTheTools_reactsToWhatTheyFound_thenReports() {
    LlmClient llm = mock(LlmClient.class);
    PeersTool tool = new PeersTool();
    when(llm.converse(anyList(), anyList()))
        .thenReturn(call("a"))
        .thenReturn(call("b"))
        .thenReturn(new Reply(FINAL, List.of(), true));
    var r = investigator(llm, tool, 4, 10).investigate(UUID.randomUUID(), null, "findings");
    assertThat(tool.runs).isEqualTo(2);
    assertThat(r.steps()).hasSize(2).allSatisfy(s -> assertThat(s.getStatus()).isEqualTo("DONE"));
    assertThat(r.stopped()).isEqualTo("answered");
    assertThat(r.hypotheses()).hasSize(2);
    assertThat(r.hypotheses().get(0).getStatus()).isEqualTo("SUPPORTED");
    assertThat(r.hypotheses().get(0).getConfidence()).isEqualTo("HIGH");
    // Values outside the vocabulary become the cautious ones.
    assertThat(r.hypotheses().get(1).getStatus()).isEqualTo("OPEN");
    assertThat(r.hypotheses().get(1).getConfidence()).isEqualTo("LOW");
    assertThat(r.summary()).isEqualTo("A scan.");
  }

  @Test
  void theRoundCapIsEnforcedHere_notAskedFor() {
    LlmClient llm = mock(LlmClient.class);
    PeersTool tool = new PeersTool();
    // A model that would call tools for ever: offered none on the last round, it answers.
    when(llm.converse(anyList(), anyList())).thenAnswer(inv -> {
      List<?> tools = inv.getArgument(1);
      return tools.isEmpty() ? new Reply(FINAL, List.of(), true) : call("x");
    });
    var r = investigator(llm, tool, 2, 10).investigate(UUID.randomUUID(), null, "findings");
    assertThat(tool.runs).isEqualTo(2);
    assertThat(r.stopped()).isEqualTo("rounds");
    assertThat(r.hypotheses()).isNotEmpty();
  }

  @Test
  void theCallCapIsEnforcedToo() {
    LlmClient llm = mock(LlmClient.class);
    PeersTool tool = new PeersTool();
    when(llm.converse(anyList(), anyList())).thenAnswer(inv -> {
      List<?> tools = inv.getArgument(1);
      return tools.isEmpty() ? new Reply(FINAL, List.of(), true) : call("x");
    });
    var r = investigator(llm, tool, 10, 3).investigate(UUID.randomUUID(), null, "findings");
    assertThat(tool.runs).isEqualTo(3);
    assertThat(r.stopped()).isEqualTo("calls");
  }

  @Test
  void aFailurePartWayKeepsTheStepsTaken() {
    LlmClient llm = mock(LlmClient.class);
    PeersTool tool = new PeersTool();
    when(llm.converse(anyList(), anyList()))
        .thenReturn(call("a"))
        .thenThrow(new LlmException("model went away"));
    var r = investigator(llm, tool, 4, 10).investigate(UUID.randomUUID(), null, "findings");
    assertThat(r.stopped()).isEqualTo("error");
    assertThat(r.steps()).hasSize(1);
    assertThat(r.found()).isTrue();
  }

  @Test
  void aModelThatCantCallToolsSaysSo_soTheStoryFallsBack() {
    LlmClient llm = mock(LlmClient.class);
    when(llm.converse(anyList(), any())).thenReturn(new Reply("{\"hypotheses\":[]}", List.of(), false));
    var r = investigator(llm, new PeersTool(), 4, 10).investigate(UUID.randomUUID(), null, "findings");
    assertThat(r.toolsOffered()).isFalse();
    assertThat(r.found()).isFalse();
  }

  @Test
  void theNarrativeGetsTheConclusionsAndTheLookups() {
    var r = new AgentInvestigator.Result(
        List.of(com.tracepcap.story.chat.dto.ChatTurnDto.ChatStepDto.builder()
            .tool("get_host").label("Host").arguments("{\"ip\":\"10.0.0.5\"}").status("DONE").summary("3 peers").build()),
        List.of(com.tracepcap.story.dto.AgentHypothesis.builder()
            .hypothesis("10.0.0.5 scans the LAN").status("SUPPORTED").confidence("HIGH").evidence("3 peers").build()),
        "A scan.", true, "time");
    StringBuilder p = new StringBuilder();
    StoryService.appendAgentInvestigation(p, r);
    assertThat(p.toString())
        .contains("[SUPPORTED, HIGH] 10.0.0.5 scans the LAN")
        .contains("evidence: 3 peers")
        .contains("Host {\"ip\":\"10.0.0.5\"}: 3 peers")
        .contains("deterministic findings above still win")
        .contains("cut short");
  }

  @Test
  void theCallCapIsExactEvenWhenOneRoundAsksForMore() {
    LlmClient llm = mock(LlmClient.class);
    PeersTool tool = new PeersTool();
    var five = new Reply(null, java.util.stream.IntStream.range(0, 5)
        .mapToObj(i -> new CallRequest("c" + i, "get_host", "{}")).toList(), true);
    when(llm.converse(anyList(), anyList())).thenAnswer(inv -> {
      List<?> tools = inv.getArgument(1);
      return tools.isEmpty() ? new Reply(FINAL, List.of(), true) : five;
    });
    var r = investigator(llm, tool, 10, 7).investigate(UUID.randomUUID(), null, "findings");
    assertThat(tool.runs).isEqualTo(7);
    assertThat(r.steps()).hasSize(7);
    assertThat(r.stopped()).isEqualTo("calls");
  }
}
