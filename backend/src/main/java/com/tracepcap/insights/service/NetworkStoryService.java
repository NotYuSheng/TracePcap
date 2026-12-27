package com.tracepcap.insights.service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracepcap.common.exception.ResourceNotFoundException;
import com.tracepcap.insights.agent.NetworkTools;
import com.tracepcap.insights.dto.NetworkStoryDto;
import com.tracepcap.insights.dto.NetworkStoryRequest;
import com.tracepcap.notes.entity.EntityNoteEntity;
import com.tracepcap.insights.entity.NetworkStoryEntity;
import com.tracepcap.insights.entity.NodeRoleEntity;
import com.tracepcap.notes.repository.EntityNoteRepository;
import com.tracepcap.insights.repository.NetworkStoryRepository;
import com.tracepcap.insights.repository.NodeRoleRepository;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity;
import com.tracepcap.monitor.entity.NetworkEntity;
import com.tracepcap.insights.entity.NetworkExternalEventEntity;
import com.tracepcap.monitor.entity.NetworkSnapshotEntity;
import com.tracepcap.insights.repository.NetworkAnnotationRepository;
import com.tracepcap.monitor.repository.NetworkChangeEventRepository;
import com.tracepcap.insights.repository.NetworkExternalEventRepository;
import com.tracepcap.monitor.repository.NetworkRepository;
import com.tracepcap.monitor.repository.NetworkSnapshotRepository;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * A monitored network's story over a range of its captures (the Monitor Story tab): the same story
 * as Analysis mode's, of how the network changed from one capture to another. The network's
 * investigation agent tests hypotheses first, with its tools held to the range, and the story is
 * written from the change events, the analyst's external events, roles and notes, and what the
 * investigation established. It replaces the network insight and the per-capture insight: a range
 * of one capture is what the per-capture insight covered.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class NetworkStoryService {

  private final NetworkStoryRepository stories;
  private final NetworkRepository networks;
  private final NetworkSnapshotRepository snapshots;
  private final NetworkChangeEventRepository changeEvents;
  private final NetworkExternalEventRepository externalEvents;
  private final NetworkAnnotationRepository annotations;
  private final NodeRoleRepository nodeRoles;
  private final EntityNoteRepository entityNotes;
  private final NetworkInsightService insights;
  private final com.tracepcap.story.service.LlmClient llm;
  private final com.tracepcap.common.settings.LlmSettings llmSettings;
  private final ObjectMapper json;
  private final com.tracepcap.story.service.AgentInvestigator agentInvestigator;
  private final NetworkTools networkTools;

  /** The range a request names, resolved against the network's captures in order. */
  record Range(List<NetworkSnapshotEntity> all, int from, int to) {
    List<NetworkSnapshotEntity> captures() {
      return all.subList(from, to + 1);
    }

    /** First and last capture's numbers, from 1. */
    int firstNumber() {
      return from + 1;
    }

    int lastNumber() {
      return to + 1;
    }
  }

  /** The network's name, for a queued job; 404 when there's no such network. */
  public String networkName(UUID networkId) {
    return insights.networkName(networkId);
  }

  /**
   * Resolves the range before a job is queued, so a bad one fails at once (CLAUDE.md: cheap checks
   * before queueing): 404 for an unknown network, 400 for a capture that isn't this network's or a
   * range that runs backwards, and for a network with no captures.
   */
  @Transactional(readOnly = true)
  public String checkRange(UUID networkId, NetworkStoryRequest req) {
    Range r = resolve(networkId, req);
    return rangeKey(r.all().get(r.from()).getId(), r.all().get(r.to()).getId());
  }

  /**
   * The range as its AI job's subject key, "first:last" capture ids: each range is its own job, so
   * one range's story can be written while another's waits, and the page follows the one it shows.
   */
  public static String rangeKey(UUID from, UUID to) {
    return from + ":" + to;
  }

  /** The latest story over exactly this range, or the network's latest when neither end is given. */
  @Transactional(readOnly = true)
  public Optional<NetworkStoryDto> latest(UUID networkId, UUID fromSnapshotId, UUID toSnapshotId) {
    networks.findById(networkId).orElseThrow(() -> new ResourceNotFoundException("Network not found: " + networkId));
    Optional<NetworkStoryEntity> found = fromSnapshotId == null && toSnapshotId == null
        ? stories.findTopByNetworkIdOrderByGeneratedAtDesc(networkId)
        : stories.findTopByNetworkIdAndFromSnapshotIdAndToSnapshotIdOrderByGeneratedAtDesc(
            networkId, fromSnapshotId, toSnapshotId);
    if (found.isEmpty()) return Optional.empty();
    Map<UUID, Integer> numbers = numbers(networkId);
    return found.map(e -> toDto(e, numbers));
  }

  // Not @Transactional: the investigation and the story take minutes on a local model.
  public NetworkStoryDto generate(UUID networkId, NetworkStoryRequest req) {
    NetworkEntity network = networks.findById(networkId)
        .orElseThrow(() -> new ResourceNotFoundException("Network not found: " + networkId));
    Range range = resolve(networkId, req);
    List<NetworkSnapshotEntity> inRange = range.captures();
    Set<UUID> ids = inRange.stream().map(NetworkSnapshotEntity::getId).collect(Collectors.toSet());
    log.info("Writing the story of network {} over snapshots {} to {}", networkId, range.firstNumber(), range.lastNumber());

    // The changes that came in with a capture in the range: those into its first capture compare
    // it with the one before, which is what a range of one capture is about.
    List<NetworkChangeEventEntity> changes = changeEvents.findByNetworkIdOrderByDetectedAtDesc(networkId).stream()
        .filter(e -> e.getToSnapshot() != null && ids.contains(e.getToSnapshot().getId()))
        .toList();
    List<NetworkExternalEventEntity> events = externalEventsIn(networkId, inRange);
    // Roles are per capture (#369): the range's last capture's are its present-day identities.
    Map<String, NodeRoleEntity> roles = nodeRoles.findByFileId(inRange.get(inRange.size() - 1).getFile().getId())
        .stream()
        .collect(Collectors.toMap(NodeRoleEntity::getEntityKey, r -> r, (a, b) -> a));
    Set<String> keys = changes.stream().map(NetworkChangeEventEntity::getEntityKey).collect(Collectors.toSet());
    Map<String, String> notes = entityNotes.findByEntityKeyIn(keys).stream()
        .collect(Collectors.toMap(EntityNoteEntity::getEntityKey, EntityNoteEntity::getNote, (a, b) -> a));
    String audience = req != null && req.getAudience() != null ? req.getAudience() : "TECHNICAL";
    String focus = req != null && req.getFocus() != null ? req.getFocus() : "SECURITY";

    String userPrompt = insights.buildUserPrompt(network, inRange, changes, events,
        annotations.findTop10ByNetworkIdOrderByCreatedAtDesc(networkId), roles, notes);
    String scope = range.firstNumber() == range.lastNumber()
        ? "snapshot " + range.firstNumber()
        : "snapshots " + range.firstNumber() + " to " + range.lastNumber();

    com.tracepcap.story.service.AgentInvestigator.Result agent = investigate(networkId, range, userPrompt, scope);
    if (agent != null) {
      StringBuilder investigation = new StringBuilder();
      com.tracepcap.story.service.StoryService.appendAgentInvestigation(investigation, agent);
      int closing = userPrompt.lastIndexOf(NetworkInsightService.CLOSING_LINE);
      userPrompt = closing >= 0
          ? userPrompt.substring(0, closing) + investigation + userPrompt.substring(closing)
          : userPrompt + investigation + "\n" + NetworkInsightService.CLOSING_LINE;
    }

    NetworkStoryEntity.NetworkStoryEntityBuilder saved = NetworkStoryEntity.builder()
        .network(network)
        .fromSnapshotId(inRange.get(0).getId())
        .toSnapshotId(inRange.get(inRange.size() - 1).getId())
        .snapshotCount(inRange.size())
        .modelUsed(llmSettings.model())
        .audience(audience)
        .focus(focus);
    NetworkStoryEntity entity;
    try {
      String raw = llm.generateCompletion(systemPrompt(audience, focus, scope), userPrompt);
      String content = normalise(NetworkInsightService.extractJson(raw), json);
      entity = saved.status("COMPLETED").content(NetworkInsightService.withAgent(content, agent)).build();
    } catch (Exception e) {
      log.error("The story of network {} failed: {}", networkId, e.getMessage());
      entity = saved.status("FAILED").errorMessage(e.getMessage()).build();
    }
    stories.save(entity);
    return toDto(entity, numbers(networkId));
  }

  /** The investigation, its tools held to the range; null when there is none to use. */
  private com.tracepcap.story.service.AgentInvestigator.Result investigate(
      UUID networkId, Range range, String userPrompt, String scope) {
    if (agentInvestigator == null || !agentInvestigator.available()) return null;
    try {
      var agent = agentInvestigator.investigate(
          networkTools.registry(agentInvestigator.captureTools(),
              new NetworkTools.Scope(range.firstNumber(), range.lastNumber())),
          new com.tracepcap.story.chat.ChatTool.ChatToolContext(null, networkId),
          NetworkInsightService.AGENT_PROMPT,
          userPrompt + "\n\nInvestigate " + scope + " now: form hypotheses about what changed and what"
              + " matters there, test them with the tools, then reply with the JSON.",
          "Story investigation of " + networkId);
      return agent.found() ? agent : null;
    } catch (Exception e) {
      log.warn("The story's investigation of network {} failed; writing it without: {}", networkId, e.getMessage());
      return null;
    }
  }

  private Range resolve(UUID networkId, NetworkStoryRequest req) {
    networks.findById(networkId).orElseThrow(() -> new ResourceNotFoundException("Network not found: " + networkId));
    List<NetworkSnapshotEntity> all = snapshots.findByNetworkIdWithFileOrderBySnapshotOrderAsc(networkId);
    if (all.isEmpty()) throw new IllegalArgumentException("This network has no captures yet.");
    int from = indexOf(all, req == null ? null : req.getFromSnapshotId(), 0);
    int to = indexOf(all, req == null ? null : req.getToSnapshotId(), all.size() - 1);
    if (from > to) throw new IllegalArgumentException("The range's first capture comes after its last.");
    return new Range(all, from, to);
  }

  private static int indexOf(List<NetworkSnapshotEntity> all, UUID id, int fallback) {
    if (id == null) return fallback;
    for (int i = 0; i < all.size(); i++) if (all.get(i).getId().equals(id)) return i;
    throw new IllegalArgumentException("That capture isn't one of this network's: " + id);
  }

  /** The analyst's external events in the range's time span, or all of them when its times are unknown. */
  private List<NetworkExternalEventEntity> externalEventsIn(UUID networkId, List<NetworkSnapshotEntity> inRange) {
    LocalDateTime start = inRange.get(0).effectiveStartTime();
    LocalDateTime end = inRange.get(inRange.size() - 1).effectiveEndTime();
    if (start == null || end == null) return externalEvents.findByNetworkIdOrderByEventTimeDesc(networkId);
    return externalEvents.findByNetworkIdAndEventTimeBetweenOrderByEventTimeAsc(networkId, start, end);
  }

  private Map<UUID, Integer> numbers(UUID networkId) {
    Map<UUID, Integer> out = new HashMap<>();
    for (NetworkSnapshotEntity s : snapshots.findByNetworkIdWithFileOrderBySnapshotOrderAsc(networkId)) {
      out.put(s.getId(), s.getSnapshotOrder() + 1);
    }
    return out;
  }

  private NetworkStoryDto toDto(NetworkStoryEntity e, Map<UUID, Integer> numbers) {
    Map<String, Object> story = null;
    if (e.getContent() != null) {
      try {
        story = json.readValue(e.getContent(), new TypeReference<>() {});
      } catch (Exception ex) {
        log.warn("Story {} has content that isn't JSON: {}", e.getId(), ex.getMessage());
      }
    }
    return NetworkStoryDto.builder()
        .id(e.getId())
        .networkId(e.getNetwork().getId())
        .fromSnapshotId(e.getFromSnapshotId())
        .toSnapshotId(e.getToSnapshotId())
        .fromNumber(e.getFromSnapshotId() == null ? null : numbers.get(e.getFromSnapshotId()))
        .toNumber(e.getToSnapshotId() == null ? null : numbers.get(e.getToSnapshotId()))
        .snapshotCount(e.getSnapshotCount())
        .generatedAt(e.getGeneratedAt())
        .status(e.getStatus())
        .errorMessage(e.getErrorMessage())
        .modelUsed(e.getModelUsed())
        .audience(e.getAudience())
        .focus(e.getFocus())
        .story(story)
        .build();
  }

  /**
   * The model's reply in the shape the Story tab reads, so a reply that's nearly right still renders
   * and one that isn't a story fails here, not in the page: lists stay lists of objects, a section
   * has a title, content and type, an event's time becomes epoch milliseconds (as the Analysis
   * story's), correlations and questions keep only their text.
   */
  static String normalise(String reply, ObjectMapper json) throws Exception {
    Map<String, Object> in;
    try {
      in = json.readValue(reply, new TypeReference<>() {});
    } catch (Exception e) {
      throw new IllegalStateException("The model's reply wasn't a story (not a JSON object).");
    }
    Map<String, Object> out = new java.util.LinkedHashMap<>();
    if (in.get("headline") instanceof String h && !h.isBlank()) out.put("headline", h);
    java.util.List<Map<String, Object>> narrative = new java.util.ArrayList<>();
    for (Map<String, Object> s : objects(in.get("narrative"))) {
      Map<String, Object> n = new java.util.LinkedHashMap<>(s);
      n.put("title", text(s.get("title")));
      n.put("content", text(s.get("content")));
      String type = text(s.get("type"));
      n.put("type", java.util.Set.of("summary", "detail", "anomaly", "conclusion").contains(type) ? type : "detail");
      if (!(s.get("keyFacts") instanceof java.util.List)) n.remove("keyFacts");
      if (!(s.get("relatedData") instanceof Map)) n.remove("relatedData");
      narrative.add(n);
    }
    out.put("narrative", narrative);
    java.util.List<Map<String, Object>> highlights = new java.util.ArrayList<>();
    for (Map<String, Object> h : objects(in.get("highlights"))) {
      Map<String, Object> n = new java.util.LinkedHashMap<>(h);
      n.put("title", text(h.get("title")));
      n.put("description", text(h.get("description")));
      n.put("timestamp", com.tracepcap.story.service.StoryService.eventTime(h.get("timestamp")));
      highlights.add(n);
    }
    out.put("highlights", highlights);
    java.util.List<Map<String, Object>> timeline = new java.util.ArrayList<>();
    for (Map<String, Object> t : objects(in.get("timeline"))) {
      Map<String, Object> n = new java.util.LinkedHashMap<>(t);
      n.put("title", text(t.get("title")));
      n.put("description", text(t.get("description")));
      n.put("timestamp", com.tracepcap.story.service.StoryService.eventTime(t.get("timestamp")));
      timeline.add(n);
    }
    out.put("timeline", timeline);
    java.util.List<Map<String, Object>> correlations = new java.util.ArrayList<>();
    for (Map<String, Object> c : objects(in.get("correlations"))) {
      correlations.add(Map.of("externalEvent", text(c.get("externalEvent")),
          "networkChange", text(c.get("networkChange")), "explanation", text(c.get("explanation"))));
    }
    out.put("correlations", correlations);
    out.put("suggestedQuestions", in.get("suggestedQuestions") instanceof java.util.List<?> q
        ? q.stream().filter(String.class::isInstance).toList() : java.util.List.of());
    if (narrative.isEmpty() && !out.containsKey("headline")) {
      throw new IllegalStateException("The model's reply had no story in it (no headline, no parts).");
    }
    return json.writeValueAsString(out);
  }

  @SuppressWarnings("unchecked")
  private static java.util.List<Map<String, Object>> objects(Object v) {
    if (!(v instanceof java.util.List<?> list)) return java.util.List.of();
    return list.stream().filter(Map.class::isInstance).map(m -> (Map<String, Object>) m).toList();
  }

  private static String text(Object v) {
    return v == null ? "" : v.toString();
  }

  /**
   * The writer's brief: the Analysis story's JSON (so the Story tab renders it the same way), about
   * how a network changed across the range, with the network's correlations of external events.
   */
  static String systemPrompt(String audience, String focus, String scope) {
    return NetworkInsightService.audienceAndFocus(audience, focus) + """


        You are writing the story of how this monitored network changed across %s, from the
        snapshots, change events, roles, analyst notes and external events below, and the
        investigation's results when given. Do NOT invent devices, addresses or events not listed.

        You must respond ONLY with valid JSON:
        {
          "headline": "...",
          "narrative": [
            { "title": "...", "lede": "...", "content": "...", "type": "summary|detail|anomaly|conclusion",
              "severity": "normal|suspicious|critical", "keyFacts": ["...", "..."],
              "relatedData": { "hosts": [] } }
          ],
          "highlights": [
            { "id": "h1", "type": "anomaly|warning|insight|info", "title": "...", "description": "...", "timestamp": null }
          ],
          "timeline": [
            { "timestamp": "2024-01-31T14:05:00", "title": "...", "description": "...", "type": "normal|suspicious|critical" }
          ],
          "correlations": [
            { "externalEvent": "...", "networkChange": "...", "explanation": "..." }
          ],
          "suggestedQuestions": ["...", "...", "..."]
        }

        Rules:
        - Every CRITICAL change event MUST appear in at least one highlight and one timeline event.
        - An anomaly is a change no external event or expected behaviour explains: make it an "anomaly" highlight.
        - Timeline "timestamp": when it happened on the network, as "yyyy-MM-ddTHH:mm:ss": a change's
          snapshot start time as given ("in snapshot 3, 2024-02-05 09:00 UTC"), an external event's time,
          written as given (same clock, no zone added). Use null only when no time is given; never invent one.
        - Correlations link one specific external event to one specific change event, and say why. Use []
          when none is supported.
        - headline: the verdict in one plain sentence of at most 25 words (what changed, where, why it matters).
        - Each section's "lede": its point in one sentence of at most 30 words, which the content then backs up.
        - Each section's "keyFacts": up to 3 numbers it rests on, each a label of at most 6 words that starts
          with the number ("12 new devices"). Use [] when it has none.
        - Each section's "severity": critical for CRITICAL changes or confirmed attack activity, suspicious for
          WARNING changes, normal otherwise.
        - Narrative: a "summary" section first, then "detail" sections per cluster of changes, then a
          "conclusion" with recommendations.
        - Identify a device fully where the narrative first names it: its address and, when given, its MAC,
          hostname and role.
        - suggestedQuestions: exactly 3, specific to these changes.
        - FORMAT each section's "content" as readable Markdown: paragraphs of 2-3 sentences separated by a
          blank line (\\n\\n), "- " bullet lists for enumerations. You may bold a key term. No headings.
        """.formatted(scope);
  }
}
