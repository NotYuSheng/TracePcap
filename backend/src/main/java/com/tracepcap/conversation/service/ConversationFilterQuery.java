package com.tracepcap.conversation.service;

import com.tracepcap.analysis.dto.ConversationFilterParams;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

/**
 * The conversation filters, from the query parameters the conversations page sends (#1485): one
 * reading for the list, its exports, and work that runs later from a stored query string.
 */
@Component
@RequiredArgsConstructor
public class ConversationFilterQuery {

  /** The parameters a filter can have: anything else in a stored query is refused. */
  public static final List<String> NAMES = List.of("ip", "port", "protocols", "l7Protocols", "apps", "categories",
      "hasRisks", "fileTypes", "riskTypes", "customSignatures", "suricataAlerts", "attack", "payloadContains",
      "sortBy", "sortDir", "search", "deviceTypes", "countries", "srcIp", "dstIp", "outcomes", "fragmented");

  private final AttackConversationFilter attackFilter;

  /** The filters from raw request parameters. */
  public static ConversationFilterParams build(
      String ip, Integer port, String protocols, String l7Protocols, String apps, String categories, Boolean hasRisks,
      String fileTypes, String riskTypes, String customSignatures, String suricataAlerts, String payloadContains,
      String sortBy, String sortDir, String search, String deviceTypes, String countries, String srcIp, String dstIp,
      String outcomes, Boolean fragmented) {
    String resolvedIp = (ip != null) ? ip : search;
    return ConversationFilterParams.builder()
        .ip(resolvedIp)
        .port(port)
        .protocols(splitComma(protocols))
        .l7Protocols(splitComma(l7Protocols))
        .apps(splitComma(apps))
        .categories(splitComma(categories))
        .hasRisks(hasRisks)
        .fileTypes(splitComma(fileTypes))
        .riskTypes(splitComma(riskTypes))
        .customSignatures(splitComma(customSignatures))
        .suricataAlerts(splitComma(suricataAlerts))
        .payloadContains(payloadContains)
        .deviceTypes(splitComma(deviceTypes))
        .countries(splitComma(countries))
        // Blank is "no filter", not "match the empty address".
        .srcIp(srcIp == null || srcIp.isBlank() ? null : srcIp.trim())
        .dstIp(dstIp == null || dstIp.isBlank() ? null : dstIp.trim())
        .outcomes(splitComma(outcomes).stream().map(o -> o.toUpperCase(Locale.ROOT)).toList())
        .fragmented(fragmented)
        .sortBy(sortBy)
        .sortDir(sortDir)
        .build();
  }

  /** The ATT&CK filter (#1480), resolved to this capture's tagged rules and their alert labels. */
  public ConversationFilterParams withAttack(ConversationFilterParams params, UUID fileId, String attack) {
    List<String> ids = splitComma(attack);
    if (ids.isEmpty()) return params;
    var sids = attackFilter.sids(fileId, ids);
    return params.toBuilder()
        .attackSids(sids)
        .attackSignatures(attackFilter.alertLabels(fileId, sids))
        .attackDetectionRules(attackFilter.detectionRuleNames(fileId, ids))
        .build();
  }

  /** A stored query string ("srcIp=10.0.0.5&protocols=TCP"), parsed and checked; never empty-means-all. */
  public static Map<String, String> parse(String query) {
    Map<String, String> q = new HashMap<>();
    if (query == null || query.isBlank()) return q;
    for (String pair : query.trim().replaceFirst("^\\?", "").split("&")) {
      if (pair.isEmpty()) continue;
      int eq = pair.indexOf('=');
      String k = URLDecoder.decode(eq < 0 ? pair : pair.substring(0, eq), StandardCharsets.UTF_8);
      String v = eq < 0 ? "" : URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
      if (!NAMES.contains(k)) throw new IllegalArgumentException("Unknown conversation filter: " + k);
      q.put(k, v);
    }
    if (q.containsKey("port") && !q.get("port").matches("\\d{1,5}")) {
      throw new IllegalArgumentException("A port is a number");
    }
    for (String b : List.of("hasRisks", "fragmented")) {
      if (q.containsKey(b) && !q.get(b).matches("(?i)true|false")) throw new IllegalArgumentException(b + " is true or false");
    }
    return q;
  }

  /** The filters a stored query string names, for one capture. */
  public ConversationFilterParams fromQuery(UUID fileId, String query) {
    Map<String, String> q = parse(query);
    ConversationFilterParams params = build(q.get("ip"), q.containsKey("port") ? Integer.valueOf(q.get("port")) : null,
        q.get("protocols"), q.get("l7Protocols"), q.get("apps"), q.get("categories"), bool(q.get("hasRisks")),
        q.get("fileTypes"), q.get("riskTypes"), q.get("customSignatures"), q.get("suricataAlerts"),
        q.get("payloadContains"), q.get("sortBy"), q.get("sortDir"), q.get("search"), q.get("deviceTypes"),
        q.get("countries"), q.get("srcIp"), q.get("dstIp"), q.get("outcomes"), bool(q.get("fragmented")));
    return withAttack(params, fileId, q.get("attack"));
  }

  private static Boolean bool(String v) {
    return v == null ? null : Boolean.parseBoolean(v);
  }

  static List<String> splitComma(String value) {
    if (value == null || value.isBlank()) return List.of();
    return Arrays.stream(value.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList();
  }
}
