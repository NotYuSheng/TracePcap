package db.migration;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import com.tracepcap.common.time.ServerTime;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.flywaydb.core.api.migration.BaseJavaMigration;
import org.flywaydb.core.api.migration.Context;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * What V93 missed when it moved stored times from the server's old zone to UTC (#1403):
 *
 * <ul>
 *   <li><b>Saved host identities of a later device</b> ({@code host_identities.ip} holds a device
 *       key, {@code ip@<start>}): the start moves as V93 moved every other key, so a saved identity
 *       still names its device.
 *   <li><b>Times inside JSON</b>: the audit log's before/after values and a monitored network's
 *       change events. They were written as zone-less ISO strings on the old clock. Each becomes
 *       UTC with a {@code Z}, so it reads as an instant whatever reads it. A string that already
 *       has a zone is left alone, which also makes this resumable: a restart part-way finds only
 *       the strings not yet moved.
 * </ul>
 *
 * <p>Nothing moves when the server ran in UTC. Not one transaction over everything: the audit log
 * can be large, so its rows commit in batches. The keys move in one transaction recorded in {@code
 * v94_moved}, so a restart doesn't move them twice.
 */
public class V94__store_times_in_utc_json_and_identities extends BaseJavaMigration {

  private static final Logger log = LoggerFactory.getLogger(V94__store_times_in_utc_json_and_identities.class);

  /** A zone-less ISO date-time, as Jackson wrote a LocalDateTime before #1403. */
  static final Pattern LOCAL_ISO = Pattern.compile("^\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}(:\\d{2}(\\.\\d{1,9})?)?$");

  /** The same, inside a JSON document's text: worth reading the row. */
  private static final String HAS_LOCAL_ISO = "\"\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}(:\\d{2}(\\.\\d{1,9})?)?\"";

  private static final Pattern KEY_START =
      Pattern.compile("^(.+)@(\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}(?::\\d{2}(?:\\.\\d{1,9})?)?)$");

  private static final int BATCH = 2_000;

  private static final ObjectMapper JSON = new ObjectMapper();

  @Override
  public boolean canExecuteInTransaction() {
    return false;
  }

  @Override
  public void migrate(Context context) throws Exception {
    ZoneId from = ServerTime.startedIn();
    if (from.normalized().equals(ZoneOffset.UTC)) {
      log.info("V94: the server ran in {}; stored times are UTC already", from);
      return;
    }
    Connection c = context.getConnection();
    boolean autoCommit = c.getAutoCommit();
    try {
      c.setAutoCommit(true);
      boolean keysMoved;
      try (Statement st = c.createStatement()) {
        // Keys aren't idempotent as JSON strings are: a restart must know they already moved.
        st.execute("CREATE TABLE IF NOT EXISTS v94_moved (what text PRIMARY KEY)");
        try (ResultSet rs = st.executeQuery("SELECT 1 FROM v94_moved WHERE what = 'identity keys'")) {
          keysMoved = rs.next();
        }
      }
      c.setAutoCommit(false);
      if (!keysMoved) moveIdentityKeys(c);
      moveJson(c, from, "audit_log", "bigint", String.valueOf(Long.MIN_VALUE), "before_value", "after_value");
      moveJson(c, from, "network_change_events", "uuid", "00000000-0000-0000-0000-000000000000", "old_value", "new_value");
      c.setAutoCommit(true);
      try (Statement st = c.createStatement()) {
        st.execute("DROP TABLE v94_moved");
      }
    } catch (Exception e) {
      c.rollback();
      throw e;
    } finally {
      c.setAutoCommit(autoCommit);
    }
  }

  /** {@code host_identities.ip} device keys, by the same shift V93 used, through a temporary suffix. */
  private static void moveIdentityKeys(Connection c) throws Exception {
    String shift = V93__store_times_in_utc.shiftSql(c, ServerTime.startedIn());
    List<String> keys = new ArrayList<>();
    try (Statement st = c.createStatement();
        ResultSet rs = st.executeQuery("SELECT DISTINCT ip FROM host_identities WHERE ip LIKE '%@%'")) {
      while (rs.next()) keys.add(rs.getString(1));
    }
    Map<String, String> moved = new LinkedHashMap<>();
    try (PreparedStatement ps = c.prepareStatement("SELECT " + shift.formatted("CAST(? AS timestamp)"))) {
      for (String key : keys) {
        Matcher m = KEY_START.matcher(key);
        if (!m.matches()) continue;
        LocalDateTime start;
        try {
          start = LocalDateTime.parse(m.group(2));
        } catch (RuntimeException e) {
          continue;
        }
        ps.setObject(1, start);
        try (ResultSet rs = ps.executeQuery()) {
          rs.next();
          moved.put(key, m.group(1) + "@" + rs.getObject(1, LocalDateTime.class));
        }
      }
    }
    try (Statement st = c.createStatement();
        PreparedStatement aside = c.prepareStatement("UPDATE host_identities SET ip = ? WHERE ip = ?");
        PreparedStatement land = c.prepareStatement("UPDATE host_identities SET ip = ? WHERE ip = ?")) {
      st.execute("ALTER TABLE host_identities DISABLE TRIGGER USER");
      for (String key : moved.keySet()) {
        aside.setString(1, key + "#v94");
        aside.setString(2, key);
        aside.executeUpdate();
      }
      int n = 0;
      for (var e : moved.entrySet()) {
        land.setString(1, e.getValue());
        land.setString(2, e.getKey() + "#v94");
        n += land.executeUpdate();
      }
      st.execute("ALTER TABLE host_identities ENABLE TRIGGER USER");
      st.execute("INSERT INTO v94_moved (what) VALUES ('identity keys')");
      c.commit();
      if (n > 0) log.info("V94: moved the start in {} saved host identities to UTC", n);
    }
  }

  /** Every zone-less ISO string in two JSON columns of {@code table}, to UTC with a Z. */
  private static void moveJson(Connection c, ZoneId from, String table, String idType, String first, String a, String b)
      throws Exception {
    String after = first;
    long total = 0;
    String select = "SELECT id::text, " + a + "::text, " + b + "::text FROM " + table
        + " WHERE id > CAST(? AS " + idType + ") AND (coalesce(" + a + "::text, '') || coalesce(" + b + "::text, '')) ~ ?"
        + " ORDER BY id LIMIT " + BATCH;
    String update = "UPDATE " + table + " SET " + a + " = CAST(? AS jsonb), " + b + " = CAST(? AS jsonb)"
        + " WHERE id = CAST(? AS " + idType + ")";
    while (true) {
      int rows = 0;
      try (PreparedStatement sel = c.prepareStatement(select);
          PreparedStatement upd = c.prepareStatement(update)) {
        sel.setString(1, after);
        sel.setString(2, HAS_LOCAL_ISO);
        try (ResultSet rs = sel.executeQuery()) {
          while (rs.next()) {
            rows++;
            after = rs.getString(1);
            upd.setString(1, moved(rs.getString(2), from));
            upd.setString(2, moved(rs.getString(3), from));
            upd.setString(3, after);
            upd.addBatch();
          }
        }
        if (rows > 0) upd.executeBatch();
      }
      c.commit();
      total += rows;
      if (rows < BATCH) break;
    }
    if (total > 0) log.info("V94: moved the times inside {} rows of {} to UTC", total, table);
  }

  /** A JSON document with every zone-less ISO string moved from {@code from} to UTC; null stays null. */
  public static String moved(String json, ZoneId from) throws Exception {
    if (json == null) return null;
    JsonNode root = JSON.readTree(json);
    return JSON.writeValueAsString(walk(root, from));
  }

  private static JsonNode walk(JsonNode node, ZoneId from) {
    if (node.isTextual()) {
      String t = node.asText();
      if (!LOCAL_ISO.matcher(t).matches()) return node;
      try {
        LocalDateTime utc =
            LocalDateTime.parse(t).atZone(from).withLaterOffsetAtOverlap().withZoneSameInstant(ZoneOffset.UTC).toLocalDateTime();
        return TextNode.valueOf(utc + "Z");
      } catch (RuntimeException e) {
        return node;
      }
    }
    if (node instanceof ObjectNode o) {
      for (Iterator<Map.Entry<String, JsonNode>> it = o.fields(); it.hasNext(); ) {
        var e = it.next();
        e.setValue(walk(e.getValue(), from));
      }
    } else if (node instanceof ArrayNode arr) {
      for (int i = 0; i < arr.size(); i++) arr.set(i, walk(arr.get(i), from));
    }
    return node;
  }
}
