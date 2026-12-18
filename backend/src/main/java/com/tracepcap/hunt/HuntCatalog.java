package com.tracepcap.hunt;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * What a hunt can ask about (#1491): each source, the fields it can filter and group by, and what
 * it can count or add up. This catalogue is the only place SQL text comes from; a hunt names
 * entries in it, and its values are bound as parameters, so nothing a person types becomes SQL.
 */
public final class HuntCatalog {

  /** How a field compares: which operators it takes and how its values are read. */
  public enum Kind { TEXT, ADDRESS, NUMBER, BOOLEAN }

  public record Field(String key, String label, String sql, Kind kind) {}

  public record Measure(String key, String label, String sql) {}

  /** A source: its rows ({@code from} ends in a {@code file_id = ?} predicate), fields and measures. */
  public record Source(String key, String label, String description, String from, Map<String, Field> fields,
      Map<String, Measure> measures) {}

  private static final Map<String, Source> SOURCES = new LinkedHashMap<>();

  static {
    add(new Source("conversations", "Conversations", "Every flow: who talked to whom, on what, how much",
        "conversations c WHERE c.file_id = ?",
        fields(
            f("srcIp", "Source address", "c.src_ip", Kind.ADDRESS),
            f("dstIp", "Destination address", "c.dst_ip", Kind.ADDRESS),
            f("srcPort", "Source port", "c.src_port", Kind.NUMBER),
            f("dstPort", "Destination port", "c.dst_port", Kind.NUMBER),
            f("protocol", "Protocol", "c.protocol", Kind.TEXT),
            f("dissected", "Dissected protocol", "c.tshark_protocol", Kind.TEXT),
            f("app", "Application", "c.app_name", Kind.TEXT),
            f("category", "Category", "c.category", Kind.TEXT),
            f("hostname", "Host name", "c.hostname", Kind.TEXT),
            f("outcome", "Connection outcome", "c.connection_outcome", Kind.TEXT),
            f("tlsVersion", "TLS version", "c.tls_version", Kind.TEXT),
            f("tlsSubject", "Certificate subject", "c.tls_subject", Kind.TEXT),
            f("tlsIssuer", "Certificate issuer", "c.tls_issuer", Kind.TEXT),
            f("ja3", "JA3", "c.ja3_client", Kind.TEXT),
            f("ja4", "JA4", "c.ja4_client", Kind.TEXT),
            f("vlan", "VLAN", "c.vlan_id", Kind.NUMBER),
            f("bytes", "Bytes", "c.total_bytes", Kind.NUMBER),
            f("packets", "Packets", "c.packet_count", Kind.NUMBER),
            f("durationMs", "Duration (ms)", "c.duration_ms", Kind.NUMBER)),
        measures(
            m("count", "Conversations", "count(*)"),
            m("bytes", "Bytes", "sum(c.total_bytes)"),
            m("packets", "Packets", "sum(c.packet_count)"),
            m("bytesSent", "Bytes sent by the source", "sum(c.bytes_src_to_dst)"),
            m("bytesReceived", "Bytes sent by the destination", "sum(c.bytes_dst_to_src)"),
            m("longestMs", "Longest (ms)", "max(c.duration_ms)"),
            m("sources", "Distinct sources", "count(DISTINCT c.src_ip)"),
            m("destinations", "Distinct destinations", "count(DISTINCT c.dst_ip)"),
            m("ports", "Distinct destination ports", "count(DISTINCT c.dst_port)"))));

    add(new Source("userAgents", "User agents", "Each HTTP User-Agent a conversation sent",
        "conversations c CROSS JOIN LATERAL unnest(c.http_user_agents) AS ua(value) WHERE c.file_id = ?",
        fields(
            f("userAgent", "User agent", "ua.value", Kind.TEXT),
            f("srcIp", "Source address", "c.src_ip", Kind.ADDRESS),
            f("dstIp", "Destination address", "c.dst_ip", Kind.ADDRESS),
            f("hostname", "Host name", "c.hostname", Kind.TEXT)),
        measures(
            m("count", "Conversations", "count(*)"),
            m("sources", "Distinct sources", "count(DISTINCT c.src_ip)"),
            m("hosts", "Distinct host names", "count(DISTINCT c.hostname)"))));

    add(new Source("dns", "DNS lookups", "Each name asked of each resolver, and its answer",
        "dns_query_log d WHERE d.file_id = ?",
        fields(
            f("server", "Resolver", "d.server_ip", Kind.ADDRESS),
            f("name", "Name", "d.query_name", Kind.TEXT),
            f("type", "Record type", "d.query_type", Kind.TEXT),
            f("rcode", "Response code", "d.response_code", Kind.TEXT),
            f("resolvable", "Resolved", "d.resolvable", Kind.BOOLEAN)),
        measures(
            m("queries", "Queries", "sum(d.query_count)"),
            m("count", "Names asked", "count(*)"),
            m("names", "Distinct names", "count(DISTINCT d.query_name)"),
            m("servers", "Distinct resolvers", "count(DISTINCT d.server_ip)"))));

    add(new Source("http", "Web requests", "Each method and path asked of each web server",
        "http_endpoint_log h WHERE h.file_id = ?",
        fields(
            f("server", "Server", "h.server_ip", Kind.ADDRESS),
            f("method", "Method", "h.method", Kind.TEXT),
            f("path", "Path", "h.path", Kind.TEXT),
            f("status", "Most common status", "h.top_status", Kind.NUMBER),
            f("contentType", "Content type", "h.content_type", Kind.TEXT),
            f("software", "Server software", "h.server_software", Kind.TEXT)),
        measures(
            m("requests", "Requests", "sum(h.request_count)"),
            m("successes", "Successful", "sum(h.success_count)"),
            m("clientErrors", "Client errors (4xx)", "sum(h.client_error_count)"),
            m("serverErrors", "Server errors (5xx)", "sum(h.server_error_count)"),
            m("paths", "Distinct paths", "count(DISTINCT h.path)"))));

    add(new Source("alerts", "IDS alerts", "Each Suricata alert as it fired",
        "ids_alerts a WHERE a.file_id = ?",
        fields(
            f("signature", "Signature", "a.signature", Kind.TEXT),
            f("category", "Category", "a.category", Kind.TEXT),
            f("severity", "Severity", "a.severity", Kind.NUMBER),
            f("sid", "Rule id", "a.sid", Kind.NUMBER),
            f("srcIp", "Source address", "a.src_ip", Kind.ADDRESS),
            f("dstIp", "Destination address", "a.dst_ip", Kind.ADDRESS),
            f("dstPort", "Destination port", "a.dst_port", Kind.NUMBER),
            f("httpHost", "HTTP host", "a.http_host", Kind.TEXT),
            f("userAgent", "User agent", "a.http_user_agent", Kind.TEXT)),
        measures(
            m("count", "Alerts", "count(*)"),
            m("signatures", "Distinct signatures", "count(DISTINCT a.signature)"),
            m("sources", "Distinct sources", "count(DISTINCT a.src_ip)"),
            m("destinations", "Distinct destinations", "count(DISTINCT a.dst_ip)"))));
  }

  private HuntCatalog() {}

  public static Source source(String key) {
    return key == null ? null : SOURCES.get(key);
  }

  public static List<Source> sources() {
    return List.copyOf(SOURCES.values());
  }

  private static void add(Source s) {
    SOURCES.put(s.key(), s);
  }

  private static Field f(String key, String label, String sql, Kind kind) {
    return new Field(key, label, sql, kind);
  }

  private static Measure m(String key, String label, String sql) {
    return new Measure(key, label, sql);
  }

  private static Map<String, Field> fields(Field... fs) {
    Map<String, Field> map = new LinkedHashMap<>();
    for (Field f : fs) map.put(f.key(), f);
    return map;
  }

  private static Map<String, Measure> measures(Measure... ms) {
    Map<String, Measure> map = new LinkedHashMap<>();
    for (Measure m : ms) map.put(m.key(), m);
    return map;
  }
}
