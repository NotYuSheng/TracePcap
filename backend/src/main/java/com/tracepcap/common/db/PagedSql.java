package com.tracepcap.common.db;

import com.tracepcap.common.dto.PagedResponse;
import java.sql.Array;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;

/**
 * One page of an aggregating SQL query, with its total (#1528). The query is given without
 * {@code LIMIT}/{@code OFFSET}; its {@code ORDER BY} must be total (tie-broken on the group keys),
 * or pages repeat and skip rows. The total comes from a {@code count(*) OVER ()} column named
 * {@code total}, so a page needs one query; a page past the end has no rows to carry it, and
 * is counted separately so the client still learns how many pages there are.
 */
public final class PagedSql {

  private PagedSql() {}

  public static <T> PagedResponse<T> page(
      JdbcTemplate jdbc, String sql, RowMapper<T> mapper, int page, int pageSize, Object... args) {
    long[] total = {0};
    Object[] paged = new Object[args.length + 2];
    System.arraycopy(args, 0, paged, 0, args.length);
    paged[args.length] = pageSize;
    paged[args.length + 1] = Math.max(0, page - 1) * pageSize;
    List<T> rows = jdbc.query(sql + " LIMIT ? OFFSET ?", (rs, i) -> {
      total[0] = rs.getLong("total");
      return mapper.mapRow(rs, i);
    }, paged);
    if (rows.isEmpty() && page > 1) {
      Long n = jdbc.queryForObject("SELECT count(*) FROM (" + sql + ") x", Long.class, args);
      total[0] = n == null ? 0 : n;
    }
    return PagedResponse.of(rows, total[0], page, pageSize);
  }

  /** A search box's text, trimmed and lower-cased; blank for none (match with {@code ? = ''}). */
  public static String search(String query) {
    return query == null ? "" : query.trim().toLowerCase(Locale.ROOT);
  }

  /** A SQL array as strings, nulls dropped; empty for a null array. */
  public static List<String> strings(Array a) throws SQLException {
    if (a == null) return List.of();
    List<String> out = new ArrayList<>();
    for (Object v : (Object[]) a.getArray()) if (v != null) out.add(v.toString());
    return out;
  }
}
