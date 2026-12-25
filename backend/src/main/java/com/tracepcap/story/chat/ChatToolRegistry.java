package com.tracepcap.story.chat;

import com.tracepcap.story.service.LlmToolSpec;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.stereotype.Component;

/** Every {@link ChatTool} bean, by name, in a stable order. */
@Component
public class ChatToolRegistry {

  private final Map<String, ChatTool> tools = new LinkedHashMap<>();

  private ChatToolRegistry(Map<String, ChatTool> tools) {
    this.tools.putAll(tools);
  }

  @org.springframework.beans.factory.annotation.Autowired
  public ChatToolRegistry(List<ChatTool> found) {
    found.stream()
        .sorted(Comparator.comparingInt(ChatToolRegistry::order).thenComparing(ChatTool::name))
        .forEach(t -> tools.put(t.name(), t));
  }

  public List<ChatTool> all() {
    return List.copyOf(tools.values());
  }

  public Optional<ChatTool> find(String name) {
    return Optional.ofNullable(tools.get(name));
  }

  /**
   * These tools less the named ones (#624): an evaluation measures what each tool adds by running
   * the story without it. Unknown names are ignored.
   */
  public ChatToolRegistry without(java.util.Collection<String> names) {
    if (names == null || names.isEmpty()) return this;
    Map<String, ChatTool> kept = new LinkedHashMap<>(tools);
    names.forEach(kept::remove);
    return new ChatToolRegistry(kept);
  }

  public List<LlmToolSpec> specs() {
    return tools.values().stream().map(ChatTool::spec).toList();
  }

  /** The tools list's order: the capture's analysis and its totals, then hosts and addresses, then packets. */
  private static int order(ChatTool t) {
    return switch (t.name()) {
      case "get_findings" -> 0;
      case "find_conversations" -> 1;
      case "count" -> 2;
      case "traffic_over_time" -> 3;
      case "get_host" -> 4;
      case "who_held_address" -> 5;
      case "dns_lookups" -> 6;
      case "where_traffic_goes" -> 7;
      case "ids_alerts" -> 8;
      case "extracted_files" -> 9;
      case "artifacts" -> 10;
      case "credentials" -> 11;
      case "check_filter" -> 12;
      default -> 50;
    };
  }
}
