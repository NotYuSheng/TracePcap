package db.migration;

import com.tracepcap.common.time.ServerTime;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.flywaydb.core.api.migration.BaseJavaMigration;
import org.flywaydb.core.api.migration.Context;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Moves every stored time from the zone the server ran in to UTC. Before this, a {@code
 * LocalDateTime} was a wall-clock time in the container's {@code TZ}. Now it is UTC, whatever the
 * {@code TZ} ({@link ServerTime}).
 *
 * <p>The zone the rows were written in is the one the JVM started in ({@link
 * ServerTime#startedIn}, the container's {@code TZ}). When that is UTC, nothing moves.
 *
 * <p><b>What moves.</b> Every {@code timestamp} column, with three exceptions:
 *
 * <ul>
 *   <li><b>Certificate validity</b> ({@code conversations.tls_not_before}, {@code tls_not_after}):
 *       nDPI and Suricata print it in UTC, and every release stored it as printed. #1409 briefly
 *       converted it to the server's zone on dev, but no release carried that.
 *   <li><b>Flyway's history.</b>
 *   <li><b>Partitioned tables:</b> they move one partition at a time, never twice.
 * </ul>
 *
 * <p>Device keys move too. A later device on an address is keyed {@code ip@<start>} (DeviceKeys),
 * and that start is a stored time written as text. Labels, roles, evidence and notes attach to
 * those keys, so the {@code @<start>} suffix in each key column moves with the occupancy it names.
 *
 * <p><b>Resumable.</b> Packet tables can be large, and one transaction over everything would hold
 * twice their size on disk and start again from nothing if the container restarted. So each table
 * or partition moves in its own transaction, together with a row in {@code v93_moved}. A restart
 * picks up after the last one done and never moves a row twice. An error stops the upgrade with
 * the work done so far kept. Flyway then records V93 as failed: fix the cause, run {@code flyway
 * repair} (or delete V93's row from {@code flyway_schema_history}), and start again. It resumes.
 *
 * <p>Each move runs with the table's own triggers off, so an {@code updated_at} trigger doesn't
 * restamp the row with the migration's own time.
 */
public class V93__store_times_in_utc extends BaseJavaMigration {

  private static final Logger log = LoggerFactory.getLogger(V93__store_times_in_utc.class);

  /** Columns already in UTC. */
  static final Set<String> ALREADY_UTC =
      Set.of("conversations.tls_not_before", "conversations.tls_not_after");

  /** Text columns that can hold a device key ({@code ip@<start>}). */
  static final List<String> KEY_COLUMNS =
      List.of(
          "ip_occupancies.device_key",
          "human_overrides.entity_key",
          "manual_evidence.entity_key",
          "node_roles.entity_key",
          "entity_notes.entity_key",
          "device_label_moves.from_key",
          "device_label_moves.to_key",
          "network_change_events.entity_key",
          "baseline_definitions.entity_key");

  /** A device key's start: the last '@', then LocalDateTime.toString. */
  private static final Pattern KEY_START =
      Pattern.compile("^(.+)@(\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}(?::\\d{2}(?:\\.\\d{1,9})?)?)$");

  /** Each table or partition commits on its own, so a restart resumes (see the class comment). */
  @Override
  public boolean canExecuteInTransaction() {
    return false;
  }

  @Override
  public void migrate(Context context) throws Exception {
    ZoneId from = ServerTime.startedIn();
    if (from.normalized().equals(ZoneOffset.UTC)) {
      log.info("V93: the server ran in {}; stored times are UTC already", from);
      return;
    }
    Connection c = context.getConnection();
    boolean autoCommit = c.getAutoCommit();
    try {
      c.setAutoCommit(true);
      try (Statement st = c.createStatement()) {
        st.execute("CREATE TABLE IF NOT EXISTS v93_moved (what text PRIMARY KEY, rows bigint, moved_at timestamp)");
      }
      Set<String> done = done(c);
      String shift = shiftSql(c, from);
      c.setAutoCommit(false);
      for (var e : timestampColumns(c).entrySet()) {
        if (done.contains(e.getKey())) continue;
        moveTimes(c, e.getKey(), e.getValue(), shift);
      }
      for (String column : KEY_COLUMNS) {
        if (done.contains("key:" + column)) continue;
        moveKeys(c, column, shift);
      }
      c.setAutoCommit(true);
      try (Statement st = c.createStatement()) {
        st.execute("DROP TABLE v93_moved");
      }
    } catch (Exception e) {
      if (!c.getAutoCommit()) c.rollback();
      throw e;
    } finally {
      c.setAutoCommit(autoCommit);
    }
  }

  /**
   * The SQL that moves a column from {@code from} to UTC, with {@code %s} for the column. A fixed
   * offset subtracts its seconds: Postgres reads a POSIX "GMT+8" with the sign the other way round.
   * A region must be one Postgres knows by the same name.
   */
  static String shiftSql(Connection c, ZoneId from) throws Exception {
    if (from.getRules().isFixedOffset()) {
      int seconds = from.getRules().getOffset(java.time.Instant.EPOCH).getTotalSeconds();
      return "%s - INTERVAL '" + seconds + " seconds'";
    }
    try (PreparedStatement ps = c.prepareStatement("SELECT 1 FROM pg_timezone_names WHERE name = ?")) {
      ps.setString(1, from.getId());
      try (ResultSet rs = ps.executeQuery()) {
        if (!rs.next()) {
          throw new IllegalStateException(
              "V93: Postgres doesn't know the zone " + from.getId() + " the server ran in; set TZ to its"
                  + " IANA name (e.g. Asia/Singapore) and start again");
        }
      }
    }
    // A pg_timezone_names name: letters, digits, '_', '+', '-', '/'. Nothing to quote.
    return "(%s AT TIME ZONE '" + from.getId() + "') AT TIME ZONE 'UTC'";
  }

  private static void moveTimes(Connection c, String table, List<String> cols, String shift) throws Exception {
    String q = quote(table);
    StringBuilder set = new StringBuilder();
    for (String col : cols) {
      if (!set.isEmpty()) set.append(", ");
      set.append(quote(col)).append(" = ").append(shift.formatted(quote(col)));
    }
    try (Statement st = c.createStatement()) {
      st.execute("ALTER TABLE " + q + " DISABLE TRIGGER USER");
      int n = st.executeUpdate("UPDATE " + q + " SET " + set);
      st.execute("ALTER TABLE " + q + " ENABLE TRIGGER USER");
      markDone(c, table, n);
      c.commit();
      if (n > 0) log.info("V93: moved {} rows of {} ({}) to UTC", n, table, cols);
    } catch (Exception e) {
      c.rollback();
      throw e;
    }
  }

  /**
   * Moves the {@code @<start>} of every device key in {@code column}. The new start comes from
   * Postgres with the same {@code shift} the columns use, so a key and the occupancy it names
   * agree even in an hour a daylight-saving change repeats. The rename goes through a temporary
   * {@code #v93} suffix, so a key never lands on another key's old value under a unique index.
   */
  private static void moveKeys(Connection c, String column, String shift) throws Exception {
    String[] tc = column.split("\\.");
    String table = quote(tc[0]);
    String col = quote(tc[1]);
    if (!exists(c, tc[0], tc[1])) {
      markDone(c, "key:" + column, 0);
      c.commit();
      return;
    }
    List<String> keys = new ArrayList<>();
    try (Statement st = c.createStatement();
        ResultSet rs = st.executeQuery("SELECT DISTINCT " + col + " FROM " + table + " WHERE " + col + " LIKE '%@%'")) {
      while (rs.next()) keys.add(rs.getString(1));
    }
    Map<String, String> moved = new LinkedHashMap<>();
    try (PreparedStatement ps = c.prepareStatement("SELECT " + shift.formatted("CAST(? AS timestamp)"))) {
      for (String key : keys) {
        String to =
            movedKey(
                key,
                start -> {
                  try {
                    ps.setObject(1, start);
                    try (ResultSet rs = ps.executeQuery()) {
                      rs.next();
                      return rs.getObject(1, LocalDateTime.class);
                    }
                  } catch (java.sql.SQLException e) {
                    throw new IllegalStateException(e);
                  }
                });
        if (to != null && !to.equals(key)) moved.put(key, to);
      }
    }
    int n = 0;
    try (Statement st = c.createStatement();
        PreparedStatement aside = c.prepareStatement("UPDATE " + table + " SET " + col + " = ? WHERE " + col + " = ?");
        PreparedStatement land = c.prepareStatement("UPDATE " + table + " SET " + col + " = ? WHERE " + col + " = ?")) {
      st.execute("ALTER TABLE " + table + " DISABLE TRIGGER USER");
      for (String key : moved.keySet()) {
        aside.setString(1, key + "#v93");
        aside.setString(2, key);
        aside.executeUpdate();
      }
      for (var e : moved.entrySet()) {
        land.setString(1, e.getValue());
        land.setString(2, e.getKey() + "#v93");
        n += land.executeUpdate();
      }
      st.execute("ALTER TABLE " + table + " ENABLE TRIGGER USER");
      markDone(c, "key:" + column, n);
      c.commit();
      if (n > 0) log.info("V93: moved the start in {} device keys of {} to UTC", n, column);
    } catch (Exception e) {
      c.rollback();
      throw e;
    }
  }

  /** {@code ip@<start>} with its start moved by {@code move}; null when it isn't a device key. */
  public static String movedKey(String key, java.util.function.UnaryOperator<LocalDateTime> move) {
    if (key == null) return null;
    Matcher m = KEY_START.matcher(key);
    if (!m.matches()) return null;
    LocalDateTime start;
    try {
      start = LocalDateTime.parse(m.group(2));
    } catch (RuntimeException e) {
      return null;
    }
    // Written as DeviceKeys writes a key: LocalDateTime.toString.
    return m.group(1) + "@" + move.apply(start);
  }

  /**
   * Table or partition → its timestamp columns. A partitioned parent is listed by its partitions
   * (each moves on its own), never itself.
   */
  public static Map<String, List<String>> timestampColumns(Connection c) throws Exception {
    Map<String, List<String>> out = new LinkedHashMap<>();
    String sql =
        "SELECT cl.relname, a.attname FROM pg_attribute a"
            + " JOIN pg_class cl ON cl.oid = a.attrelid"
            + " JOIN pg_namespace ns ON ns.oid = cl.relnamespace"
            + " WHERE ns.nspname = current_schema() AND cl.relkind = 'r'"
            + " AND a.attnum > 0 AND NOT a.attisdropped AND a.atttypid = 'timestamp'::regtype"
            + " AND cl.relname NOT IN ('flyway_schema_history', 'v93_moved')"
            + " ORDER BY cl.relname, a.attnum";
    try (Statement st = c.createStatement();
        ResultSet rs = st.executeQuery(sql)) {
      while (rs.next()) {
        String table = rs.getString(1);
        String col = rs.getString(2);
        if (ALREADY_UTC.contains(table + "." + col)) continue;
        out.computeIfAbsent(table, k -> new ArrayList<>()).add(col);
      }
    }
    return out;
  }

  private static Set<String> done(Connection c) throws Exception {
    Set<String> out = new HashSet<>();
    try (Statement st = c.createStatement();
        ResultSet rs = st.executeQuery("SELECT what FROM v93_moved")) {
      while (rs.next()) out.add(rs.getString(1));
    }
    return out;
  }

  private static void markDone(Connection c, String what, long rows) throws Exception {
    try (PreparedStatement ps = c.prepareStatement("INSERT INTO v93_moved (what, rows, moved_at) VALUES (?, ?, now())")) {
      ps.setString(1, what);
      ps.setLong(2, rows);
      ps.executeUpdate();
    }
  }

  private static boolean exists(Connection c, String table, String column) throws Exception {
    try (PreparedStatement ps =
        c.prepareStatement(
            "SELECT 1 FROM information_schema.columns WHERE table_schema = current_schema()"
                + " AND table_name = ? AND column_name = ?")) {
      ps.setString(1, table);
      ps.setString(2, column);
      try (ResultSet rs = ps.executeQuery()) {
        return rs.next();
      }
    }
  }

  private static String quote(String ident) {
    return "\"" + ident.replace("\"", "\"\"") + "\"";
  }
}
