package com.tracepcap.analysis.service;

import static com.tracepcap.common.db.PagedSql.search;
import static com.tracepcap.common.db.PagedSql.strings;

import com.tracepcap.analysis.spi.ConversationArtifactLookup;
import com.tracepcap.common.db.PagedSql;
import com.tracepcap.common.dto.PagedResponse;
import com.tracepcap.common.time.ServerTime;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.Arrays;
import java.util.List;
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
    String q = search(query);
    return PagedSql.page(jdbc,
        "WITH c AS (SELECT lower(hostname) AS h, " + SERVER + " AS srv, " + CLIENT + " AS cli, total_bytes, start_time,"
            + " end_time, app_name, tls_version FROM conversations WHERE file_id = ? AND hostname IS NOT NULL AND hostname <> '')"
            + " SELECT h, count(*) AS n, count(DISTINCT cli) AS clients, count(DISTINCT srv) AS server_count,"
            + " COALESCE(sum(total_bytes), 0) AS bytes, min(start_time) AS first_seen, max(end_time) AS last_seen,"
            + " (array_agg(DISTINCT srv))[1:5] AS servers, (array_agg(DISTINCT cli))[1:5] AS cli_sample,"
            + " (array_agg(DISTINCT app_name) FILTER (WHERE app_name IS NOT NULL))[1:3] AS apps,"
            + " bool_or(tls_version IS NOT NULL) AS tls, count(*) OVER () AS total"
            + " FROM c WHERE (? = '' OR position(? in h) > 0) GROUP BY h ORDER BY n DESC, h",
        (rs, i) -> new Website(rs.getString("h"), rs.getLong("n"), rs.getLong("clients"), rs.getLong("server_count"),
            rs.getLong("bytes"), instant(rs, "first_seen"), instant(rs, "last_seen"), strings(rs.getArray("servers")),
            strings(rs.getArray("cli_sample")), strings(rs.getArray("apps")), rs.getBoolean("tls")),
        page, pageSize, fileId, q, q);
  }

  @Override
  @Transactional(readOnly = true)
  public PagedResponse<Certificate> certificates(UUID fileId, String query, int page, int pageSize) {
    String q = search(query);
    return PagedSql.page(jdbc,
        "SELECT tls_subject, tls_issuer, tls_not_before, tls_not_after,"
            + " (array_agg(array_to_string(tls_sans, ',')) FILTER (WHERE tls_sans IS NOT NULL))[1] AS sans,"
            + " bool_or(COALESCE(tls_self_signed, false)) AS self_signed, max(tls_key_type) AS key_type,"
            + " max(tls_key_bits) AS key_bits, max(tls_sig_alg) AS sig_alg,"
            + " (array_agg(DISTINCT " + SERVER + "))[1:5] AS servers, count(DISTINCT " + SERVER + ") AS server_count,"
            + " count(*) AS n, count(*) OVER () AS total"
            + " FROM conversations WHERE file_id = ? AND (tls_subject IS NOT NULL OR tls_issuer IS NOT NULL)"
            + " AND (? = '' OR position(? in lower(COALESCE(tls_subject, '') || ' ' || COALESCE(tls_issuer, '')"
            + " || ' ' || COALESCE(array_to_string(tls_sans, ' '), ''))) > 0)"
            + " GROUP BY tls_subject, tls_issuer, tls_not_before, tls_not_after"
            + " ORDER BY n DESC, tls_subject NULLS LAST, tls_issuer NULLS LAST, tls_not_before NULLS LAST,"
            + " tls_not_after NULLS LAST",
        (rs, i) -> {
          String sans = rs.getString("sans");
          Integer bits = rs.getObject("key_bits") == null ? null : rs.getInt("key_bits");
          return new Certificate(rs.getString("tls_subject"), rs.getString("tls_issuer"), instant(rs, "tls_not_before"),
              instant(rs, "tls_not_after"), sans == null || sans.isBlank() ? List.of() : Arrays.asList(sans.split(",")),
              rs.getBoolean("self_signed"), rs.getString("key_type"), bits, rs.getString("sig_alg"),
              strings(rs.getArray("servers")), rs.getLong("server_count"), rs.getLong("n"));
        },
        page, pageSize, fileId, q, q);
  }

  @Override
  @Transactional(readOnly = true)
  public PagedResponse<UserAgent> userAgents(UUID fileId, String query, int page, int pageSize) {
    String q = search(query);
    // One row per (conversation, agent): a keep-alive conversation repeating its agent counts once.
    return PagedSql.page(jdbc,
        "SELECT ua, count(*) AS n, count(DISTINCT cli) AS clients, (array_agg(DISTINCT cli))[1:5] AS cli_sample,"
            + " count(*) OVER () AS total FROM (SELECT DISTINCT id, unnest(http_user_agents) AS ua, " + CLIENT + " AS cli"
            + " FROM conversations WHERE file_id = ? AND http_user_agents IS NOT NULL) x"
            + " WHERE ua <> '' AND (? = '' OR position(? in lower(ua)) > 0)"
            + " GROUP BY ua ORDER BY n DESC, ua",
        (rs, i) -> new UserAgent(rs.getString("ua"), rs.getLong("n"), rs.getLong("clients"),
            strings(rs.getArray("cli_sample"))),
        page, pageSize, fileId, q, q);
  }

  /**
   * The captures, oldest first, as a table of (file_id, ord) with ord counting from 0: joined to
   * the conversations so one query covers them all. Bound as one uuid[] literal, so any number of
   * snapshots is a single parameter.
   */
  private static final String SNAPSHOTS =
      "s AS (SELECT t.file_id, t.ord - 1 AS ord FROM unnest(CAST(? AS uuid[])) WITH ORDINALITY AS t(file_id, ord))";

  /** Where a group was seen, and the "new in the latest capture" filter (first capture = the last). */
  private static final String SPREAD = " min(ord) AS first_ord, max(ord) AS last_ord, count(DISTINCT ord) AS seen_in,";
  private static final String NEW_ONLY = " HAVING (NOT CAST(? AS boolean) OR min(ord) = ?)";

  private static String uuidArray(List<UUID> fileIds) {
    StringBuilder b = new StringBuilder("{");
    for (int i = 0; i < fileIds.size(); i++) b.append(i == 0 ? "" : ",").append(fileIds.get(i));
    return b.append('}').toString();
  }

  private static Spread spread(ResultSet rs) throws SQLException {
    return new Spread(rs.getInt("first_ord"), rs.getInt("last_ord"), rs.getInt("seen_in"));
  }

  @Override
  @Transactional(readOnly = true)
  public PagedResponse<NetworkWebsite> websitesAcross(
      List<UUID> fileIds, String query, boolean newInLatest, int page, int pageSize) {
    if (fileIds.isEmpty()) return PagedResponse.of(List.of(), 0, page, pageSize);
    String q = search(query);
    return PagedSql.page(jdbc,
        "WITH " + SNAPSHOTS + ", c AS (SELECT lower(hostname) AS h, " + SERVER + " AS srv, " + CLIENT + " AS cli,"
            + " total_bytes, start_time, end_time, app_name, tls_version, s.ord FROM conversations"
            + " JOIN s ON s.file_id = conversations.file_id WHERE hostname IS NOT NULL AND hostname <> '')"
            + " SELECT h, count(*) AS n, count(DISTINCT cli) AS clients, count(DISTINCT srv) AS server_count,"
            + " COALESCE(sum(total_bytes), 0) AS bytes, min(start_time) AS first_seen, max(end_time) AS last_seen,"
            + " (array_agg(DISTINCT srv))[1:5] AS servers, (array_agg(DISTINCT cli))[1:5] AS cli_sample,"
            + " (array_agg(DISTINCT app_name) FILTER (WHERE app_name IS NOT NULL))[1:3] AS apps,"
            + " bool_or(tls_version IS NOT NULL) AS tls," + SPREAD + " count(*) OVER () AS total"
            + " FROM c WHERE (? = '' OR position(? in h) > 0) GROUP BY h" + NEW_ONLY
            + " ORDER BY first_ord DESC, n DESC, h",
        (rs, i) -> new NetworkWebsite(
            new Website(rs.getString("h"), rs.getLong("n"), rs.getLong("clients"), rs.getLong("server_count"),
                rs.getLong("bytes"), instant(rs, "first_seen"), instant(rs, "last_seen"), strings(rs.getArray("servers")),
                strings(rs.getArray("cli_sample")), strings(rs.getArray("apps")), rs.getBoolean("tls")),
            spread(rs)),
        page, pageSize, uuidArray(fileIds), q, q, newInLatest, fileIds.size() - 1);
  }

  @Override
  @Transactional(readOnly = true)
  public PagedResponse<NetworkCertificate> certificatesAcross(
      List<UUID> fileIds, String query, boolean newInLatest, int page, int pageSize) {
    if (fileIds.isEmpty()) return PagedResponse.of(List.of(), 0, page, pageSize);
    String q = search(query);
    return PagedSql.page(jdbc,
        "WITH " + SNAPSHOTS
            + " SELECT tls_subject, tls_issuer, tls_not_before, tls_not_after,"
            + " (array_agg(array_to_string(tls_sans, ',')) FILTER (WHERE tls_sans IS NOT NULL))[1] AS sans,"
            + " bool_or(COALESCE(tls_self_signed, false)) AS self_signed, max(tls_key_type) AS key_type,"
            + " max(tls_key_bits) AS key_bits, max(tls_sig_alg) AS sig_alg,"
            + " (array_agg(DISTINCT " + SERVER + "))[1:5] AS servers, count(DISTINCT " + SERVER + ") AS server_count,"
            + " count(*) AS n," + SPREAD + " count(*) OVER () AS total"
            + " FROM conversations JOIN s ON s.file_id = conversations.file_id"
            + " WHERE (tls_subject IS NOT NULL OR tls_issuer IS NOT NULL)"
            + " AND (? = '' OR position(? in lower(COALESCE(tls_subject, '') || ' ' || COALESCE(tls_issuer, '')"
            + " || ' ' || COALESCE(array_to_string(tls_sans, ' '), ''))) > 0)"
            + " GROUP BY tls_subject, tls_issuer, tls_not_before, tls_not_after" + NEW_ONLY
            + " ORDER BY first_ord DESC, n DESC, tls_subject NULLS LAST, tls_issuer NULLS LAST,"
            + " tls_not_before NULLS LAST, tls_not_after NULLS LAST",
        (rs, i) -> {
          String sans = rs.getString("sans");
          Integer bits = rs.getObject("key_bits") == null ? null : rs.getInt("key_bits");
          return new NetworkCertificate(
              new Certificate(rs.getString("tls_subject"), rs.getString("tls_issuer"), instant(rs, "tls_not_before"),
                  instant(rs, "tls_not_after"), sans == null || sans.isBlank() ? List.of() : Arrays.asList(sans.split(",")),
                  rs.getBoolean("self_signed"), rs.getString("key_type"), bits, rs.getString("sig_alg"),
                  strings(rs.getArray("servers")), rs.getLong("server_count"), rs.getLong("n")),
              spread(rs));
        },
        page, pageSize, uuidArray(fileIds), q, q, newInLatest, fileIds.size() - 1);
  }

  @Override
  @Transactional(readOnly = true)
  public PagedResponse<NetworkUserAgent> userAgentsAcross(
      List<UUID> fileIds, String query, boolean newInLatest, int page, int pageSize) {
    if (fileIds.isEmpty()) return PagedResponse.of(List.of(), 0, page, pageSize);
    String q = search(query);
    return PagedSql.page(jdbc,
        "WITH " + SNAPSHOTS
            + " SELECT ua, count(*) AS n, count(DISTINCT cli) AS clients, (array_agg(DISTINCT cli))[1:5] AS cli_sample,"
            + SPREAD + " count(*) OVER () AS total FROM (SELECT DISTINCT id, unnest(http_user_agents) AS ua, "
            + CLIENT + " AS cli, s.ord FROM conversations JOIN s ON s.file_id = conversations.file_id"
            + " WHERE http_user_agents IS NOT NULL) x"
            + " WHERE ua <> '' AND (? = '' OR position(? in lower(ua)) > 0)"
            + " GROUP BY ua" + NEW_ONLY + " ORDER BY first_ord DESC, n DESC, ua",
        (rs, i) -> new NetworkUserAgent(
            new UserAgent(rs.getString("ua"), rs.getLong("n"), rs.getLong("clients"), strings(rs.getArray("cli_sample"))),
            spread(rs)),
        page, pageSize, uuidArray(fileIds), q, q, newInLatest, fileIds.size() - 1);
  }

  @Override
  @Transactional(readOnly = true)
  public NetworkCounts countsAcross(List<UUID> fileIds) {
    if (fileIds.isEmpty()) return new NetworkCounts(0, 0, 0, 0, 0, 0);
    String ids = uuidArray(fileIds);
    int latest = fileIds.size() - 1;
    long[] w = both(
        "WITH " + SNAPSHOTS + " SELECT count(*), count(*) FILTER (WHERE f = ?) FROM (SELECT min(s.ord) AS f"
            + " FROM conversations JOIN s ON s.file_id = conversations.file_id"
            + " WHERE hostname IS NOT NULL AND hostname <> '' GROUP BY lower(hostname)) x", ids, latest);
    long[] c = both(
        "WITH " + SNAPSHOTS + " SELECT count(*), count(*) FILTER (WHERE f = ?) FROM (SELECT min(s.ord) AS f"
            + " FROM conversations JOIN s ON s.file_id = conversations.file_id"
            + " WHERE tls_subject IS NOT NULL OR tls_issuer IS NOT NULL"
            + " GROUP BY tls_subject, tls_issuer, tls_not_before, tls_not_after) x", ids, latest);
    long[] u = both(
        "WITH " + SNAPSHOTS + " SELECT count(*), count(*) FILTER (WHERE f = ?) FROM (SELECT min(ord) AS f"
            + " FROM (SELECT unnest(http_user_agents) AS ua, s.ord FROM conversations"
            + " JOIN s ON s.file_id = conversations.file_id WHERE http_user_agents IS NOT NULL) y"
            + " WHERE ua <> '' GROUP BY ua) x", ids, latest);
    return new NetworkCounts(w[0], w[1], c[0], c[1], u[0], u[1]);
  }

  private long[] both(String sql, Object... args) {
    return jdbc.queryForObject(sql, (rs, i) -> new long[] {rs.getLong(1), rs.getLong(2)}, args);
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

  private static long n(Long v) {
    return v == null ? 0 : v;
  }

  private static Instant instant(ResultSet rs, String column) throws SQLException {
    LocalDateTime t = rs.getObject(column, LocalDateTime.class);
    return t == null ? null : ServerTime.toInstant(t);
  }
}
