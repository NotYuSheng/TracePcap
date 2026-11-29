package com.tracepcap.tracer.service;

import com.tracepcap.common.net.Endpoints;
import com.tracepcap.analysis.spi.ConversationLookup;
import com.tracepcap.analysis.spi.ConversationLookup.ConversationFacts;
import com.tracepcap.analysis.spi.PacketLookup;
import com.tracepcap.analysis.spi.PacketLookup.PacketFacts;
import com.tracepcap.common.exception.LlmException;
import com.tracepcap.story.service.LlmClient;
import com.tracepcap.tracer.dto.*;
import java.time.format.DateTimeFormatter;
import java.util.*;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

@Slf4j
@Service
@RequiredArgsConstructor
public class ConversationTracerService {

  private final ConversationLookup conversationLookup;
  private final PacketLookup packetLookup;
  private final LlmClient llmClient;

  /** LRU cache (max 500 entries) to avoid repeating LLM calls for the same conversation. */
  private final Map<UUID, List<StepExplanation>> explanationCache =
      Collections.synchronizedMap(new LinkedHashMap<>(128, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<UUID, List<StepExplanation>> eldest) {
          return size() > 500;
        }
      });

  private static final DateTimeFormatter TS_FMT =
      DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss.SSS 'UTC'");

  // ── Public API ────────────────────────────────────────────────────────────

  public TracerStepsResponse getSteps(UUID conversationId) {
    ConversationFacts conv = conversationLookup.conversationFactsById(conversationId)
        .orElseThrow(() -> new NoSuchElementException("Conversation not found: " + conversationId));

    List<PacketFacts> packets =
        packetLookup.packetsInConversation(conversationId);

    List<TracerStep> steps = new ArrayList<>();
    for (int i = 0; i < packets.size(); i++) {
      PacketFacts p = packets.get(i);
      String direction = p.srcIp().equals(conv.flow().srcIp()) ? "CLIENT" : "SERVER";
      steps.add(TracerStep.builder()
          .stepIndex(i)
          .packetNumber(p.packetNumber())
          .timestamp(p.timestamp() != null ? p.timestamp().format(TS_FMT) : null)
          .direction(direction)
          .protocol(p.protocol())
          .size(p.packetSize())
          .info(p.info())
          .payloadHex(p.payload())
          .build());
    }

    return TracerStepsResponse.builder()
        .conversationId(conversationId.toString())
        .srcIp(conv.flow().srcIp())
        .srcPort(conv.flow().srcPort())
        .dstIp(conv.flow().dstIp())
        .dstPort(conv.flow().dstPort())
        .protocol(conv.flow().protocol())
        .appName(conv.findings().appName())
        .steps(steps)
        .build();
  }

  /**
   * Returns the peers the traced host exchanged packets with, each flagged as responding or silent.
   * The host is the initiator (srcIp) of the given conversation. "Responded" is determined directly
   * from packet directions — a peer responded if it sent at least one packet back to the host —
   * which is reliable across protocols (ARP, ICMP, TCP/UDP port scans) regardless of nDPI risks.
   */
  public TracerPeersResponse getPeers(UUID conversationId) {
    ConversationFacts conv = conversationLookup.conversationFactsById(conversationId)
        .orElseThrow(() -> new NoSuchElementException("Conversation not found: " + conversationId));

    String hostIp = conv.flow().srcIp();
    UUID fileId = conv.fileId();

    List<ConversationFacts> hostConvs = conversationLookup.conversationFactsForIp(fileId, hostIp);

    Set<UUID> respondedConvIds = new HashSet<>(
        packetLookup.conversationIdsWithReplyFromPeer(fileId, hostIp));

    // Aggregate per peer IP: a peer counts as responding if any of its conversations had a reply.
    // Preserve packetCount-desc ordering from the query via a LinkedHashMap.
    Map<String, TracerPeer.TracerPeerBuilder> byPeer = new LinkedHashMap<>();
    Map<String, Long> packetTotals = new HashMap<>();
    Map<String, Boolean> respondedByPeer = new HashMap<>();

    for (ConversationFacts c : hostConvs) {
      String peerIp = hostIp.equals(c.flow().srcIp()) ? c.flow().dstIp() : c.flow().srcIp();
      if (peerIp == null || peerIp.equals(hostIp)) continue;
      boolean replied = respondedConvIds.contains(c.id());
      respondedByPeer.merge(peerIp, replied, Boolean::logicalOr);
      packetTotals.merge(peerIp, c.flow().packetCount(), Long::sum);
      byPeer.computeIfAbsent(
          peerIp,
          ip -> TracerPeer.builder()
              .ip(ip)
              .conversationId(c.id().toString())
              .protocol(c.flow().protocol()));
    }

    List<TracerPeer> peers = byPeer.entrySet().stream()
        .map(e -> e.getValue()
            .packetCount(packetTotals.getOrDefault(e.getKey(), 0L))
            .responded(Boolean.TRUE.equals(respondedByPeer.get(e.getKey())))
            .build())
        .toList();

    return TracerPeersResponse.builder()
        .conversationId(conversationId.toString())
        .hostIp(hostIp)
        .peers(peers)
        .build();
  }

  public TracerExplainResponse explainSteps(UUID conversationId) {
    Prepared p = prepareExplanations(conversationId);
    if (p.ready() != null) return p.ready();
    try {
      return p.ask().call();
    } catch (RuntimeException e) {
      throw e;
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  /**
   * Explanations ready to ask the model for. {@code ready} is set when no model time is needed
   * (cached, or a conversation with no packets); otherwise {@code ask} calls the model.
   * {@code name} is the conversation as people read it, e.g. {@code 10.0.0.5:443 → 1.2.3.4:51000}.
   */
  public record Prepared(
      String name, TracerExplainResponse ready, java.util.concurrent.Callable<TracerExplainResponse> ask) {}

  public Prepared prepareExplanations(UUID conversationId) {
    ConversationFacts conv = conversationLookup.conversationFactsById(conversationId)
        .orElseThrow(() -> new NoSuchElementException("Conversation not found: " + conversationId));
    String name = "%s → %s".formatted(
        Endpoints.of(conv.flow().srcIp(), conv.flow().srcPort() != null ? conv.flow().srcPort() : "?"),
        Endpoints.of(conv.flow().dstIp(), conv.flow().dstPort() != null ? conv.flow().dstPort() : "?"));

    // Return from cache if available
    List<StepExplanation> cached = explanationCache.get(conversationId);
    if (cached != null) {
      log.info("Returning cached explanations for conversation {}", conversationId);
      return new Prepared(name, TracerExplainResponse.builder()
          .conversationId(conversationId.toString())
          .explanations(cached)
          .build(), null);
    }

    List<PacketFacts> packets =
        packetLookup.packetsInConversation(conversationId);

    if (packets.isEmpty()) {
      return new Prepared(name, TracerExplainResponse.builder()
          .conversationId(conversationId.toString())
          .explanations(Collections.emptyList())
          .build(), null);
    }
    return new Prepared(name, null, () -> ask(conversationId, conv, packets));
  }

  private TracerExplainResponse ask(UUID conversationId, ConversationFacts conv, List<PacketFacts> packets) {
    String systemPrompt = buildSystemPrompt(conv);
    String userPrompt = buildUserPrompt(conv, packets);

    log.info("Generating tracer explanations for conversation {} ({} packets)", conversationId, packets.size());
    String llmResponse;
    try {
      llmResponse = llmClient.generateCompletion(systemPrompt, userPrompt);
    } catch (LlmException e) {
      log.warn("LLM call failed for tracer {}: {}", conversationId, e.getMessage());
      String errorMsg =
          switch (e.getErrorCode()) {
            case LLM_TIMEOUT ->
                "AI explanation unavailable — the language model took too long to respond.";
            case LLM_UNREACHABLE ->
                "AI explanation unavailable — could not reach the language model."
                    + " Check your LLM configuration.";
            default -> "AI explanation unavailable — " + e.getMessage();
          };
      return TracerExplainResponse.builder()
          .conversationId(conversationId.toString())
          .explanations(Collections.emptyList())
          .error(errorMsg)
          .build();
    }

    List<StepExplanation> explanations = parseExplanations(llmResponse, packets.size());
    explanationCache.put(conversationId, explanations);

    return TracerExplainResponse.builder()
        .conversationId(conversationId.toString())
        .explanations(explanations)
        .build();
  }

  // ── Prompt building ───────────────────────────────────────────────────────

  private String buildSystemPrompt(ConversationFacts conv) {
    return """
        You are a network protocol expert analysing a packet capture (PCAP) file.
        For each packet in the conversation below, provide a concise 1-2 sentence plain-English explanation of what is happening at that network step.
        Focus on what the packet means in context: handshakes, data transfers, acknowledgements, protocol-specific meaning.
        Format your response as a numbered list with one entry per packet, using the format:
        STEP <n>: <explanation>
        Keep each explanation to 1-2 sentences. Use plain language suitable for a security analyst.
        Conversation: %s -> %s (%s%s)""".formatted(
        Endpoints.of(conv.flow().srcIp(), conv.flow().srcPort() != null ? conv.flow().srcPort() : "?"),
        Endpoints.of(conv.flow().dstIp(), conv.flow().dstPort() != null ? conv.flow().dstPort() : "?"),
        conv.flow().protocol(),
        conv.findings().appName() != null ? " / " + conv.findings().appName() : "");
  }

  private String buildUserPrompt(ConversationFacts conv, List<PacketFacts> packets) {
    StringBuilder sb = new StringBuilder();
    sb.append("Explain each of the following ").append(packets.size())
        .append(" packets in the conversation.\n\n");

    for (int i = 0; i < packets.size(); i++) {
      PacketFacts p = packets.get(i);
      String dir = p.srcIp().equals(conv.flow().srcIp()) ? "CLIENT->SERVER" : "SERVER->CLIENT";
      sb.append("Packet ").append(i + 1).append(":\n");
      sb.append("  Direction: ").append(dir).append("\n");
      sb.append("  Protocol: ").append(p.protocol()).append("\n");
      sb.append("  Size: ").append(p.packetSize()).append(" bytes\n");
      if (p.info() != null && !p.info().isBlank()) {
        sb.append("  Info: ").append(p.info()).append("\n");
      }
      String ascii = extractAsciiPayload(p.payload());
      if (!ascii.isEmpty()) {
        sb.append("  Payload (ASCII): ").append(ascii).append("\n");
      }
      sb.append("\n");
    }
    return sb.toString();
  }

  /**
   * Converts up to the first 64 bytes of a hex payload string to a printable ASCII excerpt.
   * Non-printable bytes are replaced with '.'. Returns empty string if payload is null/blank.
   */
  private String extractAsciiPayload(String hexPayload) {
    if (hexPayload == null || hexPayload.isBlank()) return "";
    // Strip any whitespace
    String hex = hexPayload.replaceAll("\\s", "");
    int byteLen = Math.min(hex.length() / 2, 64);
    if (byteLen == 0) return "";
    StringBuilder ascii = new StringBuilder(byteLen);
    for (int i = 0; i < byteLen; i++) {
      int b = Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
      ascii.append((b >= 0x20 && b < 0x7f) ? (char) b : '.');
    }
    // Only return if there's meaningful printable content (at least 4 consecutive printable chars)
    String result = ascii.toString();
    if (!result.matches(".*[\\x20-\\x7e]{4,}.*")) return "";
    return result;
  }

  private List<StepExplanation> parseExplanations(String llmResponse, int packetCount) {
    // Parse "STEP N: explanation" lines from the LLM response
    List<StepExplanation> result = new ArrayList<>();
    String[] lines = llmResponse.split("\n");
    Map<Integer, StringBuilder> stepMap = new LinkedHashMap<>();

    Integer currentStep = null;
    for (String line : lines) {
      String trimmed = line.trim();
      if (trimmed.isEmpty()) continue;

      // Match "STEP N:" or "N." or "Packet N:"
      java.util.regex.Matcher m = java.util.regex.Pattern
          .compile("^(?:STEP\\s+|Packet\\s+)?(\\d+)[.:]\\s*(.*)")
          .matcher(trimmed);
      if (m.matches()) {
        int n = Integer.parseInt(m.group(1)) - 1; // 0-indexed
        if (n >= 0 && n < packetCount) {
          currentStep = n;
          stepMap.computeIfAbsent(n, k -> new StringBuilder()).append(m.group(2));
        }
      } else if (currentStep != null) {
        // Continuation line
        stepMap.computeIfAbsent(currentStep, k -> new StringBuilder())
            .append(" ").append(trimmed);
      }
    }

    // Build result list; fill gaps with a generic message
    for (int i = 0; i < packetCount; i++) {
      StringBuilder sb = stepMap.get(i);
      result.add(StepExplanation.builder()
          .stepIndex(i)
          .explanation(sb != null ? sb.toString().trim() : "Packet in the network conversation.")
          .build());
    }
    return result;
  }
}
