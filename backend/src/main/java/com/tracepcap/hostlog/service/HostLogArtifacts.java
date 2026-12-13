package com.tracepcap.hostlog.service;

import static com.tracepcap.common.db.PagedSql.search;
import static com.tracepcap.common.db.PagedSql.strings;

import com.tracepcap.common.db.PagedSql;
import com.tracepcap.common.dto.PagedResponse;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Capture-wide artifacts from the host logs (#1528): every DNS name looked up, across every DNS
 * server, and every web request path served. The logs are kept per server; these read them whole.
 */
@Service
@RequiredArgsConstructor
public class HostLogArtifacts {

  /**
   * A name looked up, across every DNS server.
   *
   * @param answered whether any lookup got an answer
   * @param responseCodes the response codes seen (NOERROR, NXDOMAIN, ...)
   * @param resolvedTo up to 10 addresses it resolved to
   * @param servers up to 5 of the DNS servers asked, of {@code serverCount}
   */
  public record DnsName(
      String name, List<String> types, long lookups, boolean answered, List<String> responseCodes,
      List<String> resolvedTo, List<String> servers, long serverCount) {}

  /** A path one web server served, with how its requests fared. */
  public record WebRequest(
      String server, String method, String path, long requests, long ok, long clientErrors, long serverErrors,
      Integer topStatus, String contentType, String serverSoftware) {}

  private final JdbcTemplate jdbc;

  @Transactional(readOnly = true)
  public PagedResponse<DnsName> dnsNames(UUID fileId, String query, int page, int pageSize) {
    String q = search(query);
    return PagedSql.page(jdbc,
        "SELECT lower(query_name) AS name, array_agg(DISTINCT query_type) FILTER (WHERE query_type IS NOT NULL) AS types,"
            + " sum(query_count) AS lookups, bool_or(resolvable) AS answered,"
            + " array_agg(DISTINCT response_code) FILTER (WHERE response_code IS NOT NULL) AS codes,"
            + " string_agg(DISTINCT resolved_ips, ',') FILTER (WHERE resolved_ips IS NOT NULL AND resolved_ips <> '') AS resolved,"
            + " (array_agg(DISTINCT server_ip))[1:5] AS servers, count(DISTINCT server_ip) AS server_count,"
            + " count(*) OVER () AS total"
            + " FROM dns_query_log WHERE file_id = ? AND (? = '' OR position(? in lower(query_name)) > 0)"
            + " GROUP BY lower(query_name) ORDER BY lookups DESC, name",
        (rs, i) -> new DnsName(rs.getString("name"), strings(rs.getArray("types")), rs.getLong("lookups"),
            rs.getBoolean("answered"), strings(rs.getArray("codes")), addresses(rs.getString("resolved")),
            strings(rs.getArray("servers")), rs.getLong("server_count")),
        page, pageSize, fileId, q, q);
  }

  @Transactional(readOnly = true)
  public PagedResponse<WebRequest> webRequests(UUID fileId, String query, int page, int pageSize) {
    String q = search(query);
    return PagedSql.page(jdbc,
        "SELECT server_ip, method, path, request_count, success_count, client_error_count, server_error_count,"
            + " top_status, content_type, server_software, count(*) OVER () AS total FROM http_endpoint_log"
            + " WHERE file_id = ? AND (? = '' OR position(? in lower(path || ' ' || server_ip)) > 0)"
            + " ORDER BY request_count DESC, path, server_ip, method NULLS LAST, id",
        (rs, i) -> {
          Integer top = rs.getObject("top_status") == null ? null : rs.getInt("top_status");
          return new WebRequest(rs.getString("server_ip"), rs.getString("method"), rs.getString("path"),
              rs.getLong("request_count"), rs.getLong("success_count"), rs.getLong("client_error_count"),
              rs.getLong("server_error_count"), top, rs.getString("content_type"), rs.getString("server_software"));
        },
        page, pageSize, fileId, q, q);
  }

  /** How many names were looked up and how many web paths served. */
  public record Counts(long dnsNames, long webRequests) {}

  @Transactional(readOnly = true)
  public Counts counts(UUID fileId) {
    Long dns = jdbc.queryForObject("SELECT count(DISTINCT lower(query_name)) FROM dns_query_log WHERE file_id = ?", Long.class, fileId);
    Long web = jdbc.queryForObject("SELECT count(*) FROM http_endpoint_log WHERE file_id = ?", Long.class, fileId);
    return new Counts(dns == null ? 0 : dns, web == null ? 0 : web);
  }

  private static List<String> addresses(String csv) {
    if (csv == null || csv.isBlank()) return List.of();
    return Arrays.stream(csv.split(",")).map(String::trim).filter(s -> !s.isEmpty()).distinct().limit(10).toList();
  }
}
