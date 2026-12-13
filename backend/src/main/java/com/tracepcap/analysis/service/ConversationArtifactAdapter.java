package com.tracepcap.analysis.service;

import com.tracepcap.analysis.spi.ConversationArtifactLookup;
import com.tracepcap.common.dto.PagedResponse;
import com.tracepcap.common.time.ServerTime;
import java.sql.Array;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** The conversations' artifacts (#1528), aggregated in SQL so a 200k-conversation capture stays one query. */
@Service
@RequiredArgsConstructor
public class ConversationArtifactAdapter implements ConversationArtifactLookup {

  /** The server's side: the one that didn't open the conversation, else the destination. */
  private static final String SERVER =
      "CASE WHEN initiator_ip IS NOT NULL AND initiator_ip = dst_ip THEN src_ip ELSE dst_ip END";
  private static final String CLIENT =
      "CASE WHEN initiator_ip IS NOT NULL AND initiator_ip = dst_ip THEN dst_ip ELSE src_ip END";

  private final JdbcTemplate jdbc;

  @Override
  @Transactional(readOnly = true)
  public PagedResponse<Website> websites(UUID fileId, String query, int page, int pageSize) {
    String q = normalise(query);
    long[] total = {0};
    List<Website> rows = jdbc.query(
        "WITH c AS (SELECT lower(hostname) AS h, " + SERVER + " AS srv, " + CLIENT + " AS cli, total_bytes, start_time,"
            + " end_time, app_name, tls_version FROM conversations WHERE file_id = ? AND hostname IS NOT NULL AND hostname <> '')"
            + " SELECT h, count(*) AS n, count(DISTINCT cli) AS clients, COALESCE(sum(total_bytes), 0) AS bytes,"
            + " min(start_time) AS first_seen, max(end_time) AS last_seen,"
            + " (array_agg(DISTINCT srv))[1:5] AS servers, (array_agg(DISTINCT cli))[1:5] AS cli_sample,"
            + " (array_agg(DISTINCT app_name) FILTER (WHERE app_name IS NOT NULL))[1:3] AS apps,"
            + " bool_or(tls_version IS NOT NULL) AS tls, count(*) OVER () AS total"
            + " FROM c WHERE (? = '' OR position(? in h) > 0) GROUP BY h ORDER BY n DESC, h LIMIT ? OFFSET ?",
        (rs, i) -> {
          total[0] = rs.getLong("total");
          return new Website(rs.getString("h"), rs.getLong("n"), rs.getLong("clients"), rs.getLong("bytes"),
              instant(rs, "first_seen"), instant(rs, "last_seen"), strings(rs.getArray("servers")),
              strings(rs.getArray("cli_sample")), strings(rs.getArray("apps")), rs.getBoolean("tls"));
        },
        fileId, q, q, pageSize, offset(page, pageSize));
    return PagedResponse.of(rows, total[0], page, pageSize);
  }

  @Override
  @Transactional(readOnly = true)
  public PagedResponse<Certificate> certificates(UUID fileId, String query, int page, int pageSize) {
    String q = normalise(query);
    long[] total = {0};
    List<Certificate> rows = jdbc.query(
        "SELECT tls_subject, tls_issuer, tls_not_before, tls_not_after,"
            + " (array_agg(array_to_string(tls_sans, ',')) FILTER (WHERE tls_sans IS NOT NULL))[1] AS sans,"
            + " bool_or(COALESCE(tls_self_signed, false)) AS self_signed, max(tls_key_type) AS key_type,"
            + " max(tls_key_bits) AS key_bits, max(tls_sig_alg) AS sig_alg,"
            + " (array_agg(DISTINCT " + SERVER + "))[1:5] AS servers, count(*) AS n, count(*) OVER () AS total"
            + " FROM conversations WHERE file_id = ? AND (tls_subject IS NOT NULL OR tls_issuer IS NOT NULL)"
            + " AND (? = '' OR position(? in lower(COALESCE(tls_subject, '') || ' ' || COALESCE(tls_issuer, '')"
            + " || ' ' || COALESCE(array_to_string(tls_sans, ' '), ''))) > 0)"
            + " GROUP BY tls_subject, tls_issuer, tls_not_before, tls_not_after ORDER BY n DESC LIMIT ? OFFSET ?",
        (rs, i) -> {
          total[0] = rs.getLong("total");
          String sans = rs.getString("sans");
          Integer bits = rs.getObject("key_bits") == null ? null : rs.getInt("key_bits");
          return new Certificate(rs.getString("tls_subject"), rs.getString("tls_issuer"), instant(rs, "tls_not_before"),
              instant(rs, "tls_not_after"), sans == null || sans.isBlank() ? List.of() : Arrays.asList(sans.split(",")),
              rs.getBoolean("self_signed"), rs.getString("key_type"), bits, rs.getString("sig_alg"),
              strings(rs.getArray("servers")), rs.getLong("n"));
        },
        fileId, q, q, pageSize, offset(page, pageSize));
    return PagedResponse.of(rows, total[0], page, pageSize);
  }

  @Override
  @Transactional(readOnly = true)
  public PagedResponse<UserAgent> userAgents(UUID fileId, String query, int page, int pageSize) {
    String q = normalise(query);
    long[] total = {0};
    List<UserAgent> rows = jdbc.query(
        "SELECT ua, count(*) AS n, count(DISTINCT cli) AS clients, (array_agg(DISTINCT cli))[1:5] AS cli_sample,"
            + " count(*) OVER () AS total FROM (SELECT unnest(http_user_agents) AS ua, " + CLIENT + " AS cli"
            + " FROM conversations WHERE file_id = ? AND http_user_agents IS NOT NULL) x"
            + " WHERE ua <> '' AND (? = '' OR position(? in lower(ua)) > 0)"
            + " GROUP BY ua ORDER BY n DESC, ua LIMIT ? OFFSET ?",
        (rs, i) -> {
          total[0] = rs.getLong("total");
          return new UserAgent(rs.getString("ua"), rs.getLong("n"), rs.getLong("clients"), strings(rs.getArray("cli_sample")));
        },
        fileId, q, q, pageSize, offset(page, pageSize));
    return PagedResponse.of(rows, total[0], page, pageSize);
  }

  @Override
  @Transactional(readOnly = true)
  public Counts counts(UUID fileId) {
    Long websites = jdbc.queryForObject(
        "SELECT count(DISTINCT lower(hostname)) FROM conversations WHERE file_id = ? AND hostname IS NOT NULL AND hostname <> ''",
        Long.class, fileId);
    Long certs = jdbc.queryForObject(
        "SELECT count(*) FROM (SELECT 1 FROM conversations WHERE file_id = ? AND (tls_subject IS NOT NULL OR tls_issuer IS NOT NULL)"
            + " GROUP BY tls_subject, tls_issuer, tls_not_before, tls_not_after) x", Long.class, fileId);
    Long uas = jdbc.queryForObject(
        "SELECT count(DISTINCT ua) FROM (SELECT unnest(http_user_agents) AS ua FROM conversations WHERE file_id = ?"
            + " AND http_user_agents IS NOT NULL) x WHERE ua <> ''", Long.class, fileId);
    return new Counts(n(websites), n(certs), n(uas));
  }

  static String normalise(String query) {
    return query == null ? "" : query.trim().toLowerCase(Locale.ROOT);
  }

  static int offset(int page, int pageSize) {
    return Math.max(0, page - 1) * pageSize;
  }

  private static long n(Long v) {
    return v == null ? 0 : v;
  }

  private static Instant instant(ResultSet rs, String column) throws SQLException {
    LocalDateTime t = rs.getObject(column, LocalDateTime.class);
    return t == null ? null : ServerTime.toInstant(t);
  }

  private static List<String> strings(Array a) throws SQLException {
    if (a == null) return List.of();
    Object[] values = (Object[]) a.getArray();
    List<String> out = new ArrayList<>();
    for (Object v : values) if (v != null) out.add(v.toString());
    return out;
  }
}
