package com.tracepcap.story.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.BufferedReader;
import java.io.StringReader;
import org.junit.jupiter.api.Test;

/** A streamed reply reads as the completion a plain request would have returned (#1422). */
class LlmStreamAssemblyTest {

  private static final ObjectMapper JSON = new ObjectMapper();
  private static final long LATER = System.nanoTime() + 60_000_000_000L;

  private static JsonNode assemble(String sse, long deadline) throws Exception {
    return assemble(sse, deadline, 300);
  }

  private static JsonNode assemble(String sse, long deadline, int idleSeconds) throws Exception {
    return JSON.readTree(LlmClient.completionFromStream(new BufferedReader(new StringReader(sse)), deadline, idleSeconds));
  }

  @Test
  void contentDeltasJoinAndTheLastFinishReasonAndUsageAreKept() throws Exception {
    JsonNode c = assemble("""
        : keep-alive
        data: {"model":"qwen3","choices":[{"index":0,"delta":{"role":"assistant","content":"Hel"}}]}

        data: {"choices":[{"index":0,"delta":{"content":"lo"},"finish_reason":null}]}
        data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}
        data: {"choices":[],"usage":{"prompt_tokens":1234,"completion_tokens":2}}
        data: [DONE]
        """, LATER);
    assertThat(c.path("model").asText()).isEqualTo("qwen3");
    assertThat(c.at("/choices/0/message/content").asText()).isEqualTo("Hello");
    assertThat(c.at("/choices/0/message/role").asText()).isEqualTo("assistant");
    assertThat(c.at("/choices/0/finish_reason").asText()).isEqualTo("stop");
    assertThat(c.at("/usage/prompt_tokens").asInt()).isEqualTo(1234);
  }

  @Test
  void reasoningIsKeptApartFromTheAnswer() throws Exception {
    JsonNode c = assemble("""
        data: {"choices":[{"delta":{"reasoning_content":"think "}}]}
        data: {"choices":[{"delta":{"reasoning_content":"more"}}]}
        data: {"choices":[{"delta":{"content":"answer"},"finish_reason":"stop"}]}
        data: [DONE]
        """, LATER);
    assertThat(c.at("/choices/0/message/reasoning_content").asText()).isEqualTo("think more");
    assertThat(c.at("/choices/0/message/content").asText()).isEqualTo("answer");
  }

  @Test
  void vllmsReasoningFieldCountsAsReasoningToo() throws Exception {
    JsonNode c = assemble("""
        data: {"choices":[{"delta":{"role":"assistant","content":""}}]}
        data: {"choices":[{"delta":{"reasoning":"The user"}}]}
        data: {"choices":[{"delta":{"reasoning":" wants hi"}}]}
        data: {"choices":[{"delta":{"content":"Hi"},"finish_reason":"stop"}]}
        data: [DONE]
        """, LATER);
    assertThat(c.at("/choices/0/message/reasoning_content").asText()).isEqualTo("The user wants hi");
    assertThat(c.at("/choices/0/message/content").asText()).isEqualTo("Hi");
  }

  @Test
  void toolCallsAreAssembledByIndexFromTheirFragments() throws Exception {
    JsonNode c = assemble("""
        data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_a","type":"function","function":{"name":"get_host","arguments":""}}]}}]}
        data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\\"ip\\":"}}]}}]}
        data: {"choices":[{"delta":{"tool_calls":[{"index":1,"id":"call_b","function":{"name":"dns_lookups","arguments":"{}"}}]}}]}
        data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\\"10.0.0.5\\"}"}}]}}]}
        data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}]}
        data: [DONE]
        """, LATER);
    JsonNode calls = c.at("/choices/0/message/tool_calls");
    assertThat(calls).hasSize(2);
    assertThat(calls.get(0).path("id").asText()).isEqualTo("call_a");
    assertThat(calls.get(0).at("/function/name").asText()).isEqualTo("get_host");
    assertThat(calls.get(0).at("/function/arguments").asText()).isEqualTo("{\"ip\":\"10.0.0.5\"}");
    assertThat(calls.get(1).at("/function/name").asText()).isEqualTo("dns_lookups");
    assertThat(c.at("/choices/0/message/content").isNull()).isTrue();
    assertThat(c.at("/choices/0/finish_reason").asText()).isEqualTo("tool_calls");
  }

  @Test
  void aStreamThatEndsWithoutDoneStillReads() throws Exception {
    JsonNode c = assemble("data: {\"choices\":[{\"delta\":{\"content\":\"x\"},\"finish_reason\":\"length\"}]}\n", LATER);
    assertThat(c.at("/choices/0/message/content").asText()).isEqualTo("x");
    assertThat(c.at("/choices/0/finish_reason").asText()).isEqualTo("length");
  }

  @Test
  void anErrorInTheStreamCarriesTheServersText() {
    assertThatThrownBy(() -> assemble("""
        data: {"error":{"message":"This model's maximum context length is 8192 tokens"}}
        """, LATER))
        .hasMessageContaining("maximum context length is 8192");
  }

  @Test
  void aStreamCutOffPartwayIsNotAWholeReply() {
    assertThatThrownBy(() -> assemble("""
        data: {"choices":[{"delta":{"content":"{\\"summary\\": \\"half"}}]}
        """, LATER))
        .isInstanceOf(LlmClient.StreamFailure.class)
        .hasMessageContaining("stopped partway");
  }

  @Test
  void aChunkThatIsntJsonIsTheServersFaultNotAnOutage() {
    assertThatThrownBy(() -> assemble("data: {not json\n", LATER))
        .isInstanceOf(LlmClient.StreamFailure.class);
  }

  @Test
  void keepAlivesAloneDontKeepAStalledServerWaitedOn() {
    // idle 0: the comment after the first data chunk already counts as too long a silence.
    assertThatThrownBy(() -> assemble(": ping\n: ping\n", LATER, 0))
        .isInstanceOf(java.net.SocketTimeoutException.class)
        .hasMessageContaining("keep-alives only");
  }

  @Test
  void bothReasoningFieldsInOneDeltaAreCountedOnce() throws Exception {
    JsonNode c = assemble("""
        data: {"choices":[{"delta":{"reasoning_content":"think","reasoning":"think"}}]}
        data: {"choices":[{"delta":{"content":"ok"},"finish_reason":"stop"}]}
        data: [DONE]
        """, LATER);
    assertThat(c.at("/choices/0/message/reasoning_content").asText()).isEqualTo("think");
  }

  @Test
  void fragmentsWithoutAnIndexContinueTheCallTheyBelongTo() throws Exception {
    JsonNode c = assemble("""
        data: {"choices":[{"delta":{"tool_calls":[{"id":"c1","function":{"name":"get_host","arguments":"{\\"ip\\":"}}]}}]}
        data: {"choices":[{"delta":{"tool_calls":[{"function":{"arguments":"\\"10.0.0.5\\"}"}}]}}]}
        data: {"choices":[{"delta":{"tool_calls":[{"id":"c2","function":{"name":"dns_lookups","arguments":"{}"}}]}}]}
        data: {"choices":[{"delta":{},"finish_reason":"tool_calls"}]}
        """, LATER);
    JsonNode calls = c.at("/choices/0/message/tool_calls");
    assertThat(calls).hasSize(2);
    assertThat(calls.get(0).at("/function/arguments").asText()).isEqualTo("{\"ip\":\"10.0.0.5\"}");
    assertThat(calls.get(1).at("/function/name").asText()).isEqualTo("dns_lookups");
  }

  @Test
  void anErrorThatOnlyEchoesTheRequestDoesntCountAsRefusingToStream() {
    String echo = "{\"detail\":[{\"type\":\"missing\",\"loc\":[\"body\",\"tools\"],\"msg\":\"Field required\","
        + "\"input\":{\"model\":\"m\",\"stream\":true}}]}";
    assertThat(LlmClient.errorText(echo)).doesNotContain("stream");
    assertThat(LlmClient.errorText("{\"error\":{\"message\":\"stream is not supported\"}}")).contains("stream");
    assertThat(LlmClient.errorText("Unrecognized request argument supplied: stream_options")).contains("stream_options");
  }

  @Test
  void aLongerLlmTimeoutRaisesTheOverallCap() {
    assertThat(LlmClient.replyCapSeconds(300)).isEqualTo(3600);
    assertThat(LlmClient.replyCapSeconds(5400)).isEqualTo(5400);
  }

  @Test
  void pastTheOverallCapItTimesOutAsAReadTimeout() {
    assertThatThrownBy(() -> assemble("data: {\"choices\":[{\"delta\":{\"content\":\"x\"}}]}\n", System.nanoTime() - 1))
        .isInstanceOf(java.net.SocketTimeoutException.class)
        .hasMessageContaining("Read timed out");
  }
}
