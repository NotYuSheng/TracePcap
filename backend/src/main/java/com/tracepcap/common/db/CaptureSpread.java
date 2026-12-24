package com.tracepcap.common.db;

import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.UUID;

/**
 * Where something was seen across several captures, oldest first (#1536): a monitored network's
 * snapshots. {@code first} and {@code last} are positions in the capture list given, and {@code
 * seenIn} how many of them it appeared in.
 *
 * <p>Also the SQL that computes it, shared by every per-capture aggregation run across captures:
 * join {@link #SNAPSHOTS} on {@code file_id}, select {@link #COLUMNS}, append {@link #NEW_ONLY}
 * after the GROUP BY, and bind {@link #uuidArray} first, then {@code newInLatest} and {@link
 * #latest} for the filter.
 */
public record CaptureSpread(int first, int last, int seenIn) {

  /**
   * The captures as a table {@code s(file_id, ord)}, ord counting from 0. One uuid[] parameter, so
   * any number of captures binds as one.
   */
  public static final String SNAPSHOTS =
      "s AS (SELECT t.file_id, t.ord - 1 AS ord FROM unnest(CAST(? AS uuid[])) WITH ORDINALITY AS t(file_id, ord))";

  /** Where a group was seen: {@code first_ord}, {@code last_ord}, {@code seen_in}. Ends in a comma. */
  public static final String COLUMNS = " min(ord) AS first_ord, max(ord) AS last_ord, count(DISTINCT ord) AS seen_in,";

  /** Keeps only groups first seen in the latest capture, when asked (two parameters). */
  public static final String NEW_ONLY = " HAVING (NOT CAST(? AS boolean) OR min(ord) = ?)";

  /** The captures as a Postgres uuid[] literal, for {@link #SNAPSHOTS}. */
  public static String uuidArray(List<UUID> fileIds) {
    StringBuilder b = new StringBuilder("{");
    for (int i = 0; i < fileIds.size(); i++) b.append(i == 0 ? "" : ",").append(fileIds.get(i));
    return b.append('}').toString();
  }

  /** The latest capture's position, for {@link #NEW_ONLY}. */
  public static int latest(List<UUID> fileIds) {
    return fileIds.size() - 1;
  }

  /** Reads {@link #COLUMNS} from a row. */
  public static CaptureSpread of(ResultSet rs) throws SQLException {
    return new CaptureSpread(rs.getInt("first_ord"), rs.getInt("last_ord"), rs.getInt("seen_in"));
  }
}
