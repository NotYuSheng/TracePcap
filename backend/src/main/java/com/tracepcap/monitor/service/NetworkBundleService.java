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
 * <p>Captures are optional (off by default). With them, the bundle also lists the network's
 * snapshots: each capture's name, hash and size, and what was recorded on it (its context and
 * notes, baseline flag, change-event reviews, notes, subnet overrides and role labels). The captures
 * travel beside the JSON in a tar ({@link #exportWithCaptures}); on import the browser uploads each
 * one, and once they're analysed it names each snapshot's new {@code fileId} in the bundle.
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
  private final SnapshotService snapshots;
  private final com.tracepcap.file.service.FileService files;
  private final PermissionService permissionService;
  private final AuditLogService auditLog;
  private final CurrentActor currentActor;

  // ── Export ──────────────────────────────────────────────────────────────────

  @Transactional(readOnly = true)
  public ObjectNode export(UUID networkId) {
    permissionService.require(PermissionAction.SEE_CAPTURES);
    return build(networkId, false);
  }

  /**
   * The bundle with its captures (#482): a tar of {@code network.json} and {@code captures/…},
   * streamed. Hands out packets, so it also needs EXPORT_PACKETS.
   */
  @Transactional(readOnly = true)
  public ObjectNode prepareWithCaptures(UUID networkId) {
    permissionService.require(PermissionAction.SEE_CAPTURES);
    permissionService.require(PermissionAction.EXPORT_PACKETS);
    return build(networkId, true);
  }

  /** Writes {@link #prepareWithCaptures}'s bundle and its captures to {@code out}. */
  public void writeTar(ObjectNode bundle, java.io.OutputStream out) throws java.io.IOException {
    TarWriter tar = new TarWriter(out);
    tar.add("network.json", json.writerWithDefaultPrettyPrinter().writeValueAsBytes(bundle));
    for (JsonNode snap : bundle.path("snapshots")) {
      UUID fileId = UUID.fromString(snap.path("sourceFileId").asText());
      try (java.io.InputStream in = files.downloadFile(fileId)) {
        if (!tar.add(snap.path("capture").asText(), snap.path("fileSize").asLong(), in)) {
          log.error("Capture {} wasn't the size on record; its copy in the bundle is padded or cut", fileId);
        }
      }
    }
    tar.finish();
  }

  private ObjectNode build(UUID networkId, boolean withSnapshots) {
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
    if (withSnapshots) bundle.set("snapshots", snapshotsOf(networkId));
    auditLog.recordRequest(withSnapshots ? "network.export-with-captures" : "network.export", AUDIT_TARGET,
        networkId.toString(), Map.of("name", net.path("name").asText(), "rows", counts(tables),
            "captures", bundle.path("snapshots").size()));
    return bundle;
  }

  /** Each snapshot, oldest first, with what was recorded on it. */
  private ArrayNode snapshotsOf(UUID networkId) {
    ArrayNode out = json.createArrayNode();
    var rows = jdbc.queryForList(
        "SELECT s.id, s.snapshot_order, s.is_baseline, s.context, s.notes, f.id AS file_id, f.file_name,"
            + " f.file_hash, f.file_size FROM network_snapshots s JOIN files f ON f.id = s.file_id"
            + " WHERE s.network_id = ? ORDER BY s.snapshot_order", networkId);
    for (var row : rows) {
      UUID snap = (UUID) row.get("id");
      UUID file = (UUID) row.get("file_id");
      int order = ((Number) row.get("snapshot_order")).intValue();
      ObjectNode o = out.addObject();
      o.put("order", order);
      o.put("sourceFileId", file.toString());
      o.put("fileName", (String) row.get("file_name"));
      o.put("fileHash", (String) row.get("file_hash"));
      o.put("fileSize", ((Number) row.get("file_size")).longValue());
      o.put("capture", captureEntry(order, (String) row.get("file_name")));
      o.put("isBaseline", Boolean.TRUE.equals(row.get("is_baseline")));
      o.put("context", (String) row.get("context"));
      o.put("notes", (String) row.get("notes"));
      o.set("reviews", rowsOf(
          "SELECT change_type, entity_type, entity_key, reviewed, notes FROM network_change_events"
              + " WHERE to_snapshot_id = ? AND (reviewed OR notes IS NOT NULL) AND resolved_by_link IS NULL", snap));
      o.set("annotations", rowsOf(
          "SELECT body, created_at, updated_at FROM network_annotations WHERE snapshot_id = ? ORDER BY created_at", snap));
      o.set("subnetOverrides", rowsOf(
          "SELECT cidr, label, description FROM snapshot_subnet_overrides WHERE snapshot_id = ? AND NOT inherited", snap));
      ArrayNode roles = rowsOf("SELECT * FROM node_roles WHERE file_id = ?", file);
      roles.forEach(rn -> { ((ObjectNode) rn).remove("id"); ((ObjectNode) rn).remove("file_id"); });
      o.set("roles", roles);
    }
    return out;
  }

  /** Where a capture sits in the tar: in snapshot order, its name made safe and short. */
  static String captureEntry(int order, String fileName) {
    String safe = (fileName == null ? "capture" : fileName).replaceAll("[^A-Za-z0-9._-]+", "_");
    if (safe.length() > 80) safe = safe.substring(safe.length() - 80);
    return String.format("captures/%03d-%s", order + 1, safe);
  }

  private ArrayNode rowsOf(String sql, Object arg) {
    ArrayNode out = json.createArrayNode();
    for (String row : jdbc.queryForList(
        "SELECT CAST(to_jsonb(t) AS text) FROM (" + sql + ") t", String.class, arg)) {
      out.add(read(row));
    }
    return out;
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
    List<JsonNode> snaps = new ArrayList<>();
    bundle.path("snapshots").forEach(snaps::add);
    if (!snaps.isEmpty()) {
      permissionService.require(PermissionAction.NETWORK_CAPTURES);
      checkCaptures(snaps);
    }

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
    if (!snaps.isEmpty()) importSnapshots(networkId, snaps, imported);
    auditLog.record("network.import", AUDIT_TARGET, networkId.toString(), null,
        Map.of("name", net.path("name").asText(), "from", bundle.path("exportedAt").asText(""), "rows", imported));
    log.info("Imported network {} ({}) by {}: {}", net.path("name").asText(), networkId, currentActor.username(), imported);
    return new NetworkBundleImportDto(networkId, net.path("name").asText(), imported, skipped);
  }

  /** Before anything is made: every snapshot names an analysed capture here, each once. */
  private void checkCaptures(List<JsonNode> snaps) {
    Set<String> seen = new HashSet<>();
    for (JsonNode s : snaps) {
      String id = s.path("fileId").asText("");
      String what = "\"" + s.path("fileName").asText("a capture") + "\"";
      if (id.isEmpty()) {
        throw new IllegalArgumentException("Upload " + what + " first: the bundle doesn't say which capture it is here.");
      }
      if (!seen.add(id)) throw new IllegalArgumentException(what + " is named for two snapshots.");
      List<String> status = jdbc.queryForList("SELECT status FROM files WHERE id = ?", String.class, UUID.fromString(id));
      if (status.isEmpty()) throw new IllegalArgumentException(what + " isn't on this TracePcap.");
      if (!"COMPLETED".equalsIgnoreCase(status.get(0))) {
        throw new IllegalArgumentException(what + " hasn't finished analysing (" + status.get(0).toLowerCase() + "). Import once it has.");
      }
    }
  }

  /** Adds each capture as a snapshot, oldest first, then puts back what was recorded on it. */
  private void importSnapshots(UUID networkId, List<JsonNode> snaps, Map<String, Integer> imported) {
    snaps.sort(java.util.Comparator.comparingInt(s -> s.path("order").asInt()));
    for (JsonNode s : snaps) {
      List<com.tracepcap.monitor.dto.SubnetOverrideInput> overrides = new ArrayList<>();
      for (JsonNode o : s.path("subnetOverrides")) {
        var in = new com.tracepcap.monitor.dto.SubnetOverrideInput();
        in.setCidr(o.path("cidr").asText());
        in.setLabel(o.path("label").isNull() ? null : o.path("label").asText(null));
        in.setDescription(o.path("description").isNull() ? null : o.path("description").asText(null));
        overrides.add(in);
      }
      snapshots.addSnapshot(networkId, UUID.fromString(s.path("fileId").asText()), overrides);
    }
    int reviews = 0, notes = 0, roles = 0;
    for (JsonNode s : snaps) {
      UUID file = UUID.fromString(s.path("fileId").asText());
      UUID snap = jdbc.queryForObject(
          "SELECT id FROM network_snapshots WHERE network_id = ? AND file_id = ?", UUID.class, networkId, file);
      jdbc.update("UPDATE network_snapshots SET is_baseline = ?, context = ?, notes = ? WHERE id = ?",
          s.path("isBaseline").asBoolean(false), text(s, "context"), text(s, "notes"), snap);
      for (JsonNode rv : s.path("reviews")) {
        reviews += jdbc.update(
            "UPDATE network_change_events SET reviewed = ?, notes = ? WHERE to_snapshot_id = ?"
                + " AND change_type = ? AND entity_type = ? AND entity_key = ? AND resolved_by_link IS NULL",
            rv.path("reviewed").asBoolean(false), text(rv, "notes"), snap,
            rv.path("change_type").asText(), rv.path("entity_type").asText(), rv.path("entity_key").asText());
      }
      for (JsonNode a : s.path("annotations")) {
        ObjectNode row = ((ObjectNode) a).deepCopy();
        row.put("id", UUID.randomUUID().toString());
        row.put("network_id", networkId.toString());
        row.put("snapshot_id", snap.toString());
        insert("network_annotations", row);
        notes++;
      }
      for (JsonNode role : s.path("roles")) {
        ObjectNode row = ((ObjectNode) role).deepCopy();
        row.put("file_id", file.toString());
        // The bundle's label wins over one carried onto this capture as it was added.
        insert("node_roles", row, "(file_id, entity_type, entity_key)");
        roles++;
      }
    }
    imported.put("snapshots", snaps.size());
    imported.put("change_event_reviews", reviews);
    imported.put("snapshot_notes", notes);
    imported.put("role_labels", roles);
  }

  private static String text(JsonNode n, String field) {
    JsonNode v = n.path(field);
    return v.isMissingNode() || v.isNull() ? null : v.asText();
  }

  private void insert(String table, ObjectNode row) {
    insert(table, row, null);
  }

  /**
   * Inserts one row from its JSON, over the columns this table has that the row names: others in
   * the bundle are dropped, and columns it lacks take their defaults. With {@code conflictKey}, a
   * row already there under that key takes the bundle's values instead.
   */
  private void insert(String table, ObjectNode row, String conflictKey) {
    Set<String> keys = new HashSet<>();
    row.fieldNames().forEachRemaining(keys::add);
    List<String> cols = columns(table).stream().filter(keys::contains).toList();
    if (cols.isEmpty()) return;
    String list = String.join(", ", cols.stream().map(c -> "\"" + c + "\"").toList());
    String upsert = "";
    if (conflictKey != null) {
      String keyCols = conflictKey.replaceAll("[()\\s]", "");
      Set<String> keyset = Set.of(keyCols.split(","));
      upsert = " ON CONFLICT " + conflictKey + " DO UPDATE SET " + String.join(", ", cols.stream()
          .filter(c -> !keyset.contains(c)).map(c -> "\"" + c + "\" = EXCLUDED.\"" + c + "\"").toList());
    }
    jdbc.update("INSERT INTO " + table + " (" + list + ") SELECT " + list
        + " FROM jsonb_populate_record(NULL::" + table + ", CAST(? AS jsonb))" + upsert, row.toString());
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
