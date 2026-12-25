package com.tracepcap.insights.agent;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.tracepcap.monitor.dto.NetworkDeviceDto;
import com.tracepcap.monitor.dto.NetworkSnapshotDto;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity;
import com.tracepcap.monitor.repository.NetworkChangeEventRepository;
import com.tracepcap.monitor.service.NetworkDeviceService;
import com.tracepcap.monitor.service.SnapshotService;
import com.tracepcap.story.chat.ChatTool;
import com.tracepcap.story.chat.ChatToolRegistry;
import com.tracepcap.story.service.LlmToolSpec;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

/**
 * The tools a monitored network's investigating agent uses (#626): what changed between snapshots,
 * the snapshots, the network's devices across them, and a drill-down that runs a capture tool on
 * one snapshot. Read-only; the network is fixed by the server (the context's {@code networkId}),
 * never chosen by the model.
 *
 * <p>Not {@link ChatTool} beans: the capture chat's registry collects those, and these need a
 * network. {@link #registry} hands them to the loop.
 */
@Component
@RequiredArgsConstructor
public class NetworkTools {

  /** Capture tools a snapshot drill-down may run: the ones that read one capture's facts. */
  static final Set<String> DRILLABLE =
      Set.of("get_host", "find_conversations", "ids_alerts", "extracted_files", "dns_lookups", "who_held_address", "get_findings",
          "count", "artifacts", "credentials");

  private final NetworkChangeEventRepository changes;
  private final SnapshotService snapshots;
  private final NetworkDeviceService devices;

  /** The network tools, plus the drill-down over {@code captureTools}. */
  public ChatToolRegistry registry(ChatToolRegistry captureTools) {
    return registry(captureTools, Scope.ALL);
  }

  /**
   * As above, over only the snapshots numbered {@code scope.first()} to {@code scope.last()} (from
   * 1, both included): a story over a range of captures (the Monitor Story tab) investigates those
   * and no others. Devices stay network-wide: a device's history is what tells a newcomer apart.
   */
  public ChatToolRegistry registry(ChatToolRegistry captureTools, Scope scope) {
    Scope s = scope == null ? Scope.ALL : scope;
    return new ChatToolRegistry(List.of(new ChangeEvents(s), new Snapshots(s), new Devices(), new InSnapshot(captureTools, s)));
  }

  /** Which snapshots the tools may read, numbered from 1, both ends included. */
  public record Scope(int first, int last) {
    public static final Scope ALL = new Scope(1, Integer.MAX_VALUE);

    boolean holds(Integer number) {
      return number != null && number >= first && number <= last;
    }

    String describe() {
      return last == Integer.MAX_VALUE ? "all snapshots" : "snapshots " + first + " to " + last;
    }
  }

  private List<NetworkSnapshotDto> ordered(UUID networkId) {
    List<NetworkSnapshotDto> all = new ArrayList<>(snapshots.listSnapshots(networkId));
    all.sort(java.util.Comparator.comparingInt(NetworkSnapshotDto::getSnapshotOrder));
    return all;
  }

  private abstract static class Tool implements ChatTool {
    public String example() { return ""; }
  }

  final class ChangeEvents extends Tool {
    private final Scope scope;

    ChangeEvents(Scope scope) {
      this.scope = scope;
    }

    public String name() { return "change_events"; }
    public String label() { return "Changes"; }
    public String summary() { return "what changed between snapshots"; }

    public LlmToolSpec spec() {
      return new LlmToolSpec(name(),
          "Changes detected between this network's consecutive snapshots: devices appearing or"
              + " disappearing, an address moving to a new MAC, new protocols or applications, new"
              + " external destinations, gateway changes. Each says what changed, between which"
              + " snapshots, old and new values, and its severity. Newest first.",
          LlmToolSpec.schema()
              .property("type", "string", "One change type, e.g. MAC_ADDED, IP_MAC_DRIFT, PROTOCOL_ADDED.")
              .property("severity", "string", "INFO, WARNING or CRITICAL.")
              .property("entity", "string", "Part of the address, MAC or name it's about.")
              .property("snapshot", "integer", "Only changes into this snapshot (its number, from 1).")
              .property("limit", "integer", "How many (default 25, at most 60).")
              .build());
    }

    public Result run(ChatToolContext ctx, JsonNode args) {
      String type = upper(text(args, "type"));
      String severity = upper(text(args, "severity"));
      String entity = text(args, "entity");
      Integer snapshot = integer(args, "snapshot");
      int limit = limit(args, 25, 60);
      Map<UUID, Integer> numberOf = new LinkedHashMap<>();
      for (var s : ordered(ctx.networkId())) numberOf.put(s.getId(), s.getSnapshotOrder() + 1);
      List<Map<String, Object>> rows = new ArrayList<>();
      Map<String, Integer> byType = new TreeMap<>();
      int total = 0;
      for (NetworkChangeEventEntity e : changes.findByNetworkIdOrderByDetectedAtDesc(ctx.networkId())) {
        if (type != null && (e.getChangeType() == null || !e.getChangeType().name().equals(type))) continue;
        if (severity != null && (e.getSeverity() == null || !e.getSeverity().name().equals(severity))) continue;
        if (entity != null && (e.getEntityKey() == null
            || !e.getEntityKey().toLowerCase(Locale.ROOT).contains(entity.toLowerCase(Locale.ROOT)))) continue;
        Integer to = e.getToSnapshot() == null ? null : numberOf.get(e.getToSnapshot().getId());
        if (!scope.holds(to)) continue; // outside the story's range
        if (snapshot != null && !snapshot.equals(to)) continue;
        total++;
        byType.merge(String.valueOf(e.getChangeType()), 1, Integer::sum);
        if (rows.size() >= limit) continue;
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("type", String.valueOf(e.getChangeType()));
        r.put("severity", String.valueOf(e.getSeverity()));
        r.put("entity", e.getEntityKey());
        r.put("from", e.getFromSnapshot() == null ? null : numberOf.get(e.getFromSnapshot().getId()));
        r.put("to", to);
        r.put("old", e.getOldValue());
        r.put("new", e.getNewValue());
        if (e.isReviewed()) r.put("reviewed", true);
        if (e.getNotes() != null && !e.getNotes().isBlank()) r.put("analystNote", e.getNotes());
        rows.add(r);
      }
      return Result.of(com.tracepcap.common.text.Humanize.plural(total, "change") + (byType.isEmpty() ? "" : " " + byType),
          Map.of("total", total, "byType", byType, "changes", rows));
    }
  }

  final class Snapshots extends Tool {
    private final Scope scope;

    Snapshots(Scope scope) {
      this.scope = scope;
    }

    public String name() { return "snapshots"; }
    public String label() { return "Snapshots"; }
    public String summary() { return "the network's captures over time"; }

    public LlmToolSpec spec() {
      return new LlmToolSpec(name(),
          "This network's snapshots in order (number 1 is the first): the capture's time span,"
              + " packets and bytes, how many changes it brought and how many were critical, its"
              + " security signals, and the analyst's context and notes.",
          LlmToolSpec.schema().build());
    }

    public Result run(ChatToolContext ctx, JsonNode args) {
      List<Map<String, Object>> rows = new ArrayList<>();
      for (var s : ordered(ctx.networkId())) {
        if (!scope.holds(s.getSnapshotOrder() + 1)) continue;
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("snapshot", s.getSnapshotOrder() + 1);
        r.put("capture", s.getFileName());
        r.put("start", s.getStartTime() == null ? null : s.getStartTime().toString());
        r.put("end", s.getEndTime() == null ? null : s.getEndTime().toString());
        r.put("packets", s.getPacketCount());
        r.put("bytes", s.getTotalBytes());
        r.put("changes", s.getChangeCount());
        r.put("critical", s.getCriticalCount());
        r.put("securitySignals", s.getSecuritySignalCount());
        if (s.getContext() != null) r.put("context", s.getContext());
        if (s.getNotes() != null) r.put("analystNotes", s.getNotes());
        rows.add(r);
      }
      return Result.of(com.tracepcap.common.text.Humanize.plural(rows.size(), "snapshot"), Map.of("snapshots", rows));
    }
  }

  final class Devices extends Tool {
    public String name() { return "devices"; }
    public String label() { return "Devices"; }
    public String summary() { return "devices across snapshots, by MAC"; }

    public LlmToolSpec spec() {
      return new LlmToolSpec(name(),
          "The network's devices across its snapshots, one per MAC (rotated private MACs an"
              + " analyst linked count as one): name, type, vendor, label, each address it used, in which"
              + " snapshots and how it was seen holding it (dhcp: a server leased it; arp: the device"
              + " claimed it in ARP or IPv6 neighbour discovery; traffic: only frames carried the MAC, which a router's does for hosts"
              + " beyond it), and irregularities (virtual-machine or container MAC, a MAC"
              + " seen as two machines, a private MAC).",
          LlmToolSpec.schema()
              .property("query", "string", "Part of a name, address, MAC or vendor.")
              .property("irregularOnly", "boolean", "True for only devices with an irregularity.")
              .property("limit", "integer", "How many (default 20, at most 40).")
              .build());
    }

    public Result run(ChatToolContext ctx, JsonNode args) {
      boolean irregular = Boolean.TRUE.equals(bool(args, "irregularOnly"));
      var page = devices.list(ctx.networkId(), text(args, "query"), irregular ? "irregular" : null, 1, limit(args, 20, 40));
      List<Map<String, Object>> rows = new ArrayList<>();
      for (NetworkDeviceDto d : page.getData()) {
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("mac", d.getMac());
        if (d.getMacs() != null && d.getMacs().size() > 1) r.put("linkedMacs", d.getMacs());
        r.put("name", d.getName());
        r.put("type", d.getDeviceType());
        r.put("vendor", d.getVendor());
        if (d.getLabel() != null) r.put("label", d.getLabel());
        List<String> addrs = new ArrayList<>();
        if (d.getAddresses() != null) {
          for (var a : d.getAddresses()) {
            // Already numbered from 1 by NetworkDeviceService, as change_events and in_snapshot are.
            // How it was seen holding it (#1681): a DHCP lease beats an ARP claim beats traffic alone.
            String how = a.getSeenBy() == null || a.getSeenBy().isEmpty() ? "" : "; seen by " + String.join(", ", a.getSeenBy());
            addrs.add(a.getIp() + " (snapshots " + a.getFirstSnapshot() + "–" + a.getLastSnapshot() + how + ")");
          }
        }
        r.put("addresses", addrs);
        r.put("snapshotsSeen", d.getSeenInFileIds() == null ? 0 : d.getSeenInFileIds().size());
        if (d.getFlags() != null && !d.getFlags().isEmpty()) {
          r.put("irregularities", d.getFlags().stream().map(NetworkDeviceDto.Flag::getText).toList());
        }
        rows.add(r);
      }
      return Result.of(com.tracepcap.common.text.Humanize.plural(page.getTotal(), "device"),
          Map.of("total", page.getTotal(), "devices", rows));
    }
  }

  /** Runs one capture tool on one snapshot's capture: the drill-down into what a change was. */
  final class InSnapshot extends Tool {
    private final ChatToolRegistry captureTools;
    private final Scope scope;

    InSnapshot(ChatToolRegistry captureTools, Scope scope) {
      this.captureTools = captureTools;
      this.scope = scope;
    }

    public String name() { return "in_snapshot"; }
    public String label() { return "Look inside a snapshot"; }
    public String summary() { return "a capture tool, on one snapshot"; }

    public LlmToolSpec spec() {
      return new LlmToolSpec(name(),
          "Look inside one snapshot's capture with a capture tool: get_host (one address: name,"
              + " type, MAC, peers), find_conversations (flows by ip, port, protocol, app), ids_alerts"
              + " (Suricata alerts by signature), extracted_files (files transferred), dns_lookups,"
              + " who_held_address, get_findings, artifacts (websites, certificates, user agents),"
              + " credentials (logins sent in the clear, never the secret). Pass that tool's own"
              + " arguments in 'arguments'.",
          LlmToolSpec.schema()
              .property("snapshot", "integer", "The snapshot's number, from 1.")
              .property("tool", "string", "get_host, find_conversations, ids_alerts, extracted_files, dns_lookups, who_held_address, get_findings, artifacts or credentials.")
              .property("arguments", "object", "The tool's arguments, e.g. {\"ip\": \"10.0.0.5\"}.")
              .build());
    }

    public Result run(ChatToolContext ctx, JsonNode args) {
      Integer number = integer(args, "snapshot");
      String tool = text(args, "tool");
      if (number == null || tool == null) throw new IllegalArgumentException("Give a snapshot number and a tool.");
      if (!DRILLABLE.contains(tool)) throw new IllegalArgumentException("Not a tool for one snapshot: " + tool);
      List<NetworkSnapshotDto> all = ordered(ctx.networkId());
      if (number < 1 || number > all.size()) {
        throw new IllegalArgumentException("This network has snapshots 1 to " + all.size() + ".");
      }
      if (!scope.holds(number)) {
        throw new IllegalArgumentException("This investigation covers " + scope.describe() + ".");
      }
      NetworkSnapshotDto snap = all.get(number - 1);
      ChatTool inner = captureTools.find(tool).orElseThrow(() -> new IllegalArgumentException("No tool " + tool));
      JsonNode innerArgs = args.has("arguments") && args.get("arguments").isObject()
          ? args.get("arguments")
          : new com.fasterxml.jackson.databind.ObjectMapper().createObjectNode();
      Result r = inner.run(new ChatToolContext(snap.getFileId(), ctx.networkId()), innerArgs);
      return new Result("snapshot " + number + ": " + r.summary(), r.data(), null);
    }
  }

  // Lenient argument reading, as the capture tools do.
  private static String text(JsonNode a, String n) {
    JsonNode v = a == null ? null : a.get(n);
    if (v == null || v.isNull()) return null;
    String s = v.asText().trim();
    return s.isEmpty() ? null : s;
  }

  private static Integer integer(JsonNode a, String n) {
    JsonNode v = a == null ? null : a.get(n);
    if (v == null || v.isNull()) return null;
    if (v.isNumber()) return v.asInt();
    try {
      return Integer.parseInt(v.asText().trim());
    } catch (NumberFormatException e) {
      return null;
    }
  }

  private static Boolean bool(JsonNode a, String n) {
    JsonNode v = a == null ? null : a.get(n);
    if (v == null || v.isNull()) return null;
    return v.isBoolean() ? v.asBoolean() : Boolean.parseBoolean(v.asText());
  }

  private static int limit(JsonNode a, int fallback, int max) {
    Integer n = integer(a, "limit");
    return n == null || n < 1 ? fallback : Math.min(n, max);
  }

  private static String upper(String s) {
    return s == null ? null : s.toUpperCase(Locale.ROOT);
  }
}
