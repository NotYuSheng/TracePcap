package com.tracepcap.monitor.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.tracepcap.common.exception.ResourceNotFoundException;
import com.tracepcap.config.security.CurrentActor;
import com.tracepcap.governance.AuditLogService;
import com.tracepcap.governance.PermissionAction;
import com.tracepcap.governance.PermissionService;
import com.tracepcap.monitor.dto.NetworkBundleImportDto;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * One monitored network as a portable bundle (#482), to move it onto another deployment without
 * restoring that deployment's whole database: its definition and settings, baseline, subnet
 * labels, address ranges, org rules, network detection rules and suppressions, device links,
 * timeline events and network notes.
 *
 * <p>Rows travel as JSON objects named by column, and are read back with Postgres's own
 * {@code jsonb_populate_record} over the columns both deployments have, so a bundle from a
 * slightly older or newer version still imports: a column the target lacks is dropped, one the
 * bundle lacks takes its default. Import always makes a new network with new ids; nothing on the
 * target is overwritten.
 *
 * <p>Captures, and what hangs off them (snapshots, their change-event reviews and labels), aren't
 * in this bundle yet.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class NetworkBundleService {

  public static final String FORMAT = "tracepcap.network";
  public static final int VERSION = 1;
  private static final String AUDIT_TARGET = "network";

  /** The network's rows that stand without its captures; the WHERE picks this network's. */
  private record Part(String table, String where) {}

  private static final List<Part> PARTS = List.of(
      new Part("baseline_definitions", "network_id = ?"),
      new Part("subnet_definitions", "network_id = ?"),
      new Part("custom_private_ranges", "network_id = ?"),
      new Part("ip_org_rules", "network_id = ?"),
      new Part("detection_rules", "network_id = ? AND scope = 'NETWORK' AND file_id IS NULL"),
      new Part("rule_suppressions", "network_id = ?"),
      new Part("device_links", "network_id = ?"),
      new Part("network_external_events", "network_id = ?"),
      new Part("network_annotations", "network_id = ? AND snapshot_id IS NULL"));

  /** Not carried: the target sets them. */
  private static final Set<String> NETWORK_OWN = Set.of("id", "created_at", "updated_at", "edit_version");

  private final JdbcTemplate jdbc;
  private final ObjectMapper json;
  private final PermissionService permissionService;
  private final AuditLogService auditLog;
  private final CurrentActor currentActor;

  // ── Export ──────────────────────────────────────────────────────────────────

  @Transactional(readOnly = true)
  public ObjectNode export(UUID networkId) {
    permissionService.require(PermissionAction.SEE_CAPTURES);
    List<String> network = jdbc.queryForList(
        "SELECT CAST(to_jsonb(n) AS text) FROM networks n WHERE id = ?", String.class, networkId);
    if (network.isEmpty()) throw new ResourceNotFoundException("Network not found: " + networkId);

    ObjectNode bundle = json.createObjectNode();
    bundle.put("format", FORMAT);
    bundle.put("version", VERSION);
    bundle.put("exportedAt", Instant.now().toString());
    bundle.put("schemaVersion", jdbc.queryForObject(
        "SELECT max(version) FROM flyway_schema_history WHERE success", String.class));
    ObjectNode net = (ObjectNode) read(network.get(0));
    NETWORK_OWN.forEach(net::remove);
    bundle.set("network", net);

    ObjectNode tables = bundle.putObject("tables");
    for (Part p : PARTS) {
      ArrayNode rows = tables.putArray(p.table());
      for (String row : jdbc.queryForList(
          "SELECT CAST(to_jsonb(t) AS text) FROM " + p.table() + " t WHERE " + p.where(), String.class, networkId)) {
        ObjectNode r = (ObjectNode) read(row);
        r.remove("network_id");
        rows.add(r);
      }
    }
    auditLog.recordRequest("network.export", AUDIT_TARGET, networkId.toString(),
        Map.of("name", net.path("name").asText(), "rows", counts(tables)));
    return bundle;
  }

  // ── Import ──────────────────────────────────────────────────────────────────

  /** Makes a new network from a bundle; nothing on this deployment is changed. */
  @Transactional
  public NetworkBundleImportDto importBundle(JsonNode bundle) {
    permissionService.require(PermissionAction.NETWORK_CREATE);
    if (bundle == null || !FORMAT.equals(bundle.path("format").asText())) {
      throw new IllegalArgumentException("That isn't a TracePcap network bundle.");
    }
    int version = bundle.path("version").asInt(0);
    if (version < 1 || version > VERSION) {
      throw new IllegalArgumentException("This bundle's format (version " + version
          + ") is newer than this TracePcap reads (" + VERSION + "). Update TracePcap, then import it.");
    }
    JsonNode source = bundle.path("network");
    String name = source.path("name").asText("").trim();
    if (name.isEmpty()) throw new IllegalArgumentException("The bundle's network has no name.");

    UUID networkId = UUID.randomUUID();
    ObjectNode net = source.deepCopy();
    NETWORK_OWN.forEach(net::remove);
    net.put("id", networkId.toString());
    net.put("name", freeName(name));
    insert("networks", net);

    Map<String, Integer> imported = new LinkedHashMap<>();
    List<String> skipped = new ArrayList<>();
    JsonNode tables = bundle.path("tables");
    Map<String, String> ruleIds = new HashMap<>(); // the bundle's network rule id → its new one

    for (Part p : PARTS) {
      int n = 0;
      for (JsonNode row : tables.path(p.table())) {
        if (!row.isObject()) continue;
        ObjectNode r = ((ObjectNode) row).deepCopy();
        r.put("network_id", networkId.toString());
        switch (p.table()) {
          case "detection_rules" -> {
            String fresh = UUID.randomUUID().toString();
            ruleIds.put(r.path("id").asText(), fresh);
            r.put("id", fresh);
            r.putNull("promoted_from"); // a rule on the other deployment
          }
          case "rule_suppressions" -> {
            String rule = r.path("rule_id").asText();
            String mapped = ruleIds.get(rule);
            if (mapped != null) {
              r.put("rule_id", mapped);
            } else if (!ruleExists(rule)) {
              skipped.add("A suppression of a rule this deployment doesn't have (" + rule + ")");
              continue;
            }
          }
          case "baseline_definitions", "network_external_events", "network_annotations" ->
              r.put("id", UUID.randomUUID().toString());
          default -> r.remove("id"); // serial ids: the target's sequence picks them
        }
        insert(p.table(), r);
        n++;
      }
      imported.put(p.table(), n);
    }

    if (!tables.isObject()) skipped.add("The bundle had no network data besides its definition");
    auditLog.record("network.import", AUDIT_TARGET, networkId.toString(), null,
        Map.of("name", net.path("name").asText(), "from", bundle.path("exportedAt").asText(""), "rows", imported));
    log.info("Imported network {} ({}) by {}: {}", net.path("name").asText(), networkId, currentActor.username(), imported);
    return new NetworkBundleImportDto(networkId, net.path("name").asText(), imported, skipped);
  }

  /**
   * Inserts one row from its JSON, over the columns this table has that the row names: others in
   * the bundle are dropped, and columns it lacks take their defaults.
   */
  private void insert(String table, ObjectNode row) {
    Set<String> keys = new HashSet<>();
    row.fieldNames().forEachRemaining(keys::add);
    List<String> cols = columns(table).stream().filter(keys::contains).toList();
    if (cols.isEmpty()) return;
    String list = String.join(", ", cols.stream().map(c -> "\"" + c + "\"").toList());
    jdbc.update("INSERT INTO " + table + " (" + list + ") SELECT " + list
        + " FROM jsonb_populate_record(NULL::" + table + ", CAST(? AS jsonb))", row.toString());
  }

  private final Map<String, List<String>> columnCache = new java.util.concurrent.ConcurrentHashMap<>();

  private List<String> columns(String table) {
    return columnCache.computeIfAbsent(table, t -> jdbc.queryForList(
        "SELECT column_name FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = ?"
            + " ORDER BY ordinal_position", String.class, t));
  }

  private boolean ruleExists(String id) {
    try {
      UUID rule = UUID.fromString(id);
      Integer n = jdbc.queryForObject("SELECT count(*) FROM detection_rules WHERE id = ?", Integer.class, rule);
      return n != null && n > 0;
    } catch (IllegalArgumentException e) {
      return false;
    }
  }

  /** The bundle's name, or with "(imported)" when this deployment has a network by that name. */
  private String freeName(String name) {
    String candidate = name;
    for (int i = 1; taken(candidate); i++) {
      candidate = name + (i == 1 ? " (imported)" : " (imported " + i + ")");
    }
    return candidate;
  }

  private boolean taken(String name) {
    Integer n = jdbc.queryForObject("SELECT count(*) FROM networks WHERE lower(name) = lower(?)", Integer.class, name);
    return n != null && n > 0;
  }

  private JsonNode read(String text) {
    try {
      return json.readTree(text);
    } catch (Exception e) {
      throw new IllegalStateException("Couldn't read a row: " + e.getMessage(), e);
    }
  }

  private static Map<String, Integer> counts(ObjectNode tables) {
    Map<String, Integer> out = new LinkedHashMap<>();
    tables.fields().forEachRemaining(e -> out.put(e.getKey(), e.getValue().size()));
    return out;
  }
}
