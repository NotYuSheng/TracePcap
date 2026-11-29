package db.migration;

import com.tracepcap.common.time.ServerTime;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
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
 * ServerTime#startedIn}, the container's {@code TZ}). When that is already UTC, nothing moves.
 *
 * <p>Every {@code timestamp} column moves, with three exceptions:
 *
 * <ul>
 *   <li><b>Certificate validity</b> ({@code conversations.tls_not_before}, {@code tls_not_after}):
 *       nDPI and Suricata print it in UTC, and it was stored as printed.
 *   <li><b>Flyway's history.</b>
 *   <li><b>Partitions:</b> they move with their parent (packets), and moving them as well would
 *       move them twice.
 * </ul>
 *
 * <p>Each table moves in one UPDATE, with its own triggers off, so an {@code updated_at} trigger
 * doesn't restamp the row with the migration's own time.
 */
public class V93__store_times_in_utc extends BaseJavaMigration {

  private static final Logger log = LoggerFactory.getLogger(V93__store_times_in_utc.class);

  /** Columns already in UTC. */
  static final Set<String> ALREADY_UTC =
      Set.of("conversations.tls_not_before", "conversations.tls_not_after");

  @Override
  public void migrate(Context context) throws Exception {
    ZoneId from = ServerTime.startedIn();
    if (from.getRules().isFixedOffset() && from.getRules().getOffset(Instant.EPOCH).getTotalSeconds() == 0) {
      log.info("V93: the server ran in {}; stored times are UTC already", from);
      return;
    }
    Connection c = context.getConnection();
    Map<String, List<String>> columns = timestampColumns(c);
    // A zone name goes into the SQL as a literal: check it is one Postgres knows (and quote-free).
    String zone = from.getId();
    if (!zone.matches("[A-Za-z0-9_+\\-/]+")) throw new IllegalStateException("Unexpected zone id " + zone);
    try (Statement st = c.createStatement()) {
      for (var e : columns.entrySet()) {
        String table = quote(e.getKey());
        StringBuilder set = new StringBuilder();
        for (String col : e.getValue()) {
          if (!set.isEmpty()) set.append(", ");
          String q = quote(col);
          set.append(q).append(" = (").append(q).append(" AT TIME ZONE '").append(zone)
              .append("') AT TIME ZONE 'UTC'");
        }
        st.execute("ALTER TABLE " + table + " DISABLE TRIGGER USER");
        int n = st.executeUpdate("UPDATE " + table + " SET " + set);
        st.execute("ALTER TABLE " + table + " ENABLE TRIGGER USER");
        if (n > 0) log.info("V93: moved {} rows of {} ({}) from {} to UTC", n, e.getKey(), e.getValue(), zone);
      }
    }
  }

  /** Table → its timestamp columns, for tables and partitioned parents (not partitions). */
  public static Map<String, List<String>> timestampColumns(Connection c) throws Exception {
    Map<String, List<String>> out = new LinkedHashMap<>();
    String sql =
        "SELECT cl.relname, a.attname FROM pg_attribute a"
            + " JOIN pg_class cl ON cl.oid = a.attrelid"
            + " JOIN pg_namespace ns ON ns.oid = cl.relnamespace"
            + " WHERE ns.nspname = current_schema() AND cl.relkind IN ('r', 'p') AND NOT cl.relispartition"
            + " AND a.attnum > 0 AND NOT a.attisdropped AND a.atttypid = 'timestamp'::regtype"
            + " AND cl.relname <> 'flyway_schema_history'"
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

  private static String quote(String ident) {
    return "\"" + ident.replace("\"", "\"\"") + "\"";
  }
}
