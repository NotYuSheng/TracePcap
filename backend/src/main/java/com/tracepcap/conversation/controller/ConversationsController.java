package com.tracepcap.conversation.controller;
import com.tracepcap.governance.AuditedAccess;

import com.tracepcap.governance.PermissionService;
import com.tracepcap.governance.PermissionAction;
import com.tracepcap.analysis.dto.ConversationDetailResponse;
import com.tracepcap.analysis.dto.ConversationFacetCountsResponse;
import com.tracepcap.analysis.dto.ConversationFilterParams;
import com.tracepcap.analysis.dto.ConversationResponse;
import com.tracepcap.analysis.dto.EntityStatsResponse;
import com.tracepcap.analysis.dto.SessionResponse;
import com.tracepcap.conversation.service.ConversationQueryService;
import com.tracepcap.analysis.service.SessionReconstructionService;
import com.tracepcap.common.dto.PagedResponse;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.Parameter;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

/** REST controller for conversation operations */
@Slf4j
@RestController
@RequestMapping("/conversations")
@RequiredArgsConstructor
@Tag(
    name = "Conversations",
    description = "Per-file conversation listing, facets, export, and session reconstruction")
public class ConversationsController {

  private final PermissionService permissionService;

  private final ConversationQueryService conversationQueryService;
  private final com.tracepcap.conversation.service.AttackConversationFilter attackFilter;
  private final SessionReconstructionService sessionReconstructionService;


  /** Get conversations for a file with optional filtering, sorting, and pagination */
  @GetMapping("/{fileId}")
  @Operation(summary = "Get conversations with filtering, sorting, and pagination")
  public ResponseEntity<PagedResponse<ConversationResponse>> getConversations(
      @PathVariable UUID fileId,
      @Parameter(description = "Page number (1-indexed)") @RequestParam(defaultValue = "1")
          int page,
      @Parameter(description = "Number of items per page") @RequestParam(defaultValue = "25")
          int pageSize,
      @Parameter(description = "Filter by IP address or hostname (src, dst, or hostname contains)")
          @RequestParam(required = false)
          String ip,
      @Parameter(description = "Filter by port number (src or dst)") @RequestParam(required = false)
          Integer port,
      @Parameter(description = "Comma-separated list of L4 protocols to include")
          @RequestParam(required = false)
          String protocols,
      @Parameter(description = "Comma-separated list of L7 protocols (tshark) to include")
          @RequestParam(required = false)
          String l7Protocols,
      @Parameter(description = "Comma-separated list of application names to include")
          @RequestParam(required = false)
          String apps,
      @Parameter(description = "Comma-separated list of categories to include")
          @RequestParam(required = false)
          String categories,
      @Parameter(description = "When true, only conversations with flow risks are returned")
          @RequestParam(required = false)
          Boolean hasRisks,
      @Parameter(description = "Comma-separated list of detected file types to include")
          @RequestParam(required = false)
          String fileTypes,
      @Parameter(description = "Comma-separated list of nDPI risk types to include")
          @RequestParam(required = false)
          String riskTypes,
      @Parameter(description = "Comma-separated list of custom signature rule names to include")
          @RequestParam(required = false)
          String customSignatures,
      @Parameter(description = "Comma-separated list of Suricata IDS alerts to include")
          @RequestParam(required = false)
          String suricataAlerts,
      @Parameter(
              description =
                  "Comma-separated MITRE ATT&CK tactic or technique ids (#1480): conversations whose"
                      + " IDS alerts are tagged with any of them. A parent technique takes its"
                      + " sub-techniques")
          @RequestParam(required = false)
          String attack,
      @Parameter(
              description =
                  "Filter conversations whose payload contains this pattern (ASCII or hex, e.g."
                      + " 'GET /admin', '0x474554', '47 45 54')")
          @RequestParam(required = false)
          String payloadContains,
      @Parameter(
              description = "Field to sort by: srcIp, dstIp, packets, bytes, duration, startTime")
          @RequestParam(required = false)
          String sortBy,
      @Parameter(description = "Sort direction: asc (default) or desc")
          @RequestParam(required = false)
          String sortDir,
      @Parameter(description = "Legacy alias for ip param") @RequestParam(required = false)
          String search,
      @Parameter(
              description =
                  "Comma-separated list of device types to include (ROUTER, MOBILE,"
                      + " LAPTOP_DESKTOP, SERVER, IOT, UNKNOWN, or custom)")
          @RequestParam(required = false)
          String deviceTypes,
      @Parameter(
              description =
                  "Comma-separated list of ISO 3166-1 alpha-2 country codes to include (e.g. US,CN,SG)")
          @RequestParam(required = false)
          String countries,
      @Parameter(
              description =
                  "Exact source address. With dstIp, matches one directional src → dst pair (#471);"
                      + " unlike ip, which is a contains-match on either end")
          @RequestParam(required = false)
          String srcIp,
      @Parameter(description = "Exact destination address (see srcIp)")
          @RequestParam(required = false)
          String dstIp,
      @Parameter(
              description =
                  "Comma-separated connection outcomes (#1233): ANSWERED, NO_ANSWER, REJECTED,"
                      + " UNKNOWN (not TCP, or the capture joined after the SYN)")
          @RequestParam(required = false)
          String outcomes,
      @Parameter(description = "When true, only conversations whose packets arrived in IP fragments (#345)")
          @RequestParam(required = false)
          Boolean fragmented,
      @Parameter(
              description =
                  "View in this network (#925): its own detection rules' matches are added to"
                      + " customSignatures and count for that filter")
          @RequestParam(required = false)
          UUID networkId) {

    if (page < 1) page = 1;
    if (pageSize < 1) pageSize = 25;
    if (pageSize > 10000) pageSize = 10000;

    ConversationFilterParams params =
        buildFilterParams(
            ip,
            port,
            protocols,
            l7Protocols,
            apps,
            categories,
            hasRisks,
            fileTypes,
            riskTypes,
            customSignatures,
            suricataAlerts,
            payloadContains,
            sortBy,
            sortDir,
            search,
            deviceTypes,
            countries,
            srcIp,
            dstIp,
            outcomes,
            fragmented);
    params = withAttack(params, fileId, attack);

    log.info(
        "GET /api/conversations/{} - page:{}, pageSize:{}, ip:{}, port:{}, protocols:{}, l7Protocols:{}, apps:{}, categories:{}, hasRisks:{}, fileTypes:{}, riskTypes:{}, sortBy:{} {}",
        fileId,
        page,
        pageSize,
        params.getIp(),
        port,
        protocols,
        l7Protocols,
        apps,
        categories,
        hasRisks,
        fileTypes,
        riskTypes,
        sortBy,
        sortDir);

    return ResponseEntity.ok(conversationQueryService.getConversations(fileId, page, pageSize, params, networkId));
  }

  /**
   * Authoritative aggregate stats (conversation/packet/byte totals + top peer IPs) for a single
   * APPLICATION or PROTOCOL entity, computed across ALL matching conversations (#436). Exactly one
   * of {@code app} or {@code l7Protocol} must be supplied.
   */
  @GetMapping("/{fileId}/entity-stats")
  @Operation(summary = "Aggregate stats for an APPLICATION or PROTOCOL entity across all pages")
  public ResponseEntity<EntityStatsResponse> getEntityStats(
      @PathVariable UUID fileId,
      @Parameter(description = "Application name to aggregate over") @RequestParam(required = false)
          String app,
      @Parameter(description = "L7 (tshark) protocol to aggregate over")
          @RequestParam(required = false)
          String l7Protocol) {
    return ResponseEntity.ok(conversationQueryService.getEntityStats(fileId, app, l7Protocol));
  }

  /** Conversations per filter value, for the counts beside each filter chip. */
  @GetMapping("/{fileId}/facet-counts")
  @Operation(summary = "Count conversations per filter value (protocol, app, risk, country, ...)")
  public ResponseEntity<ConversationFacetCountsResponse> getFacetCounts(@PathVariable UUID fileId) {
    return ResponseEntity.ok(conversationQueryService.getFacetCounts(fileId));
  }

  /** Returns the distinct detected file types found in packets for this file. */
  @GetMapping("/{fileId}/file-types")
  @Operation(summary = "List distinct detected file types for a file")
  public ResponseEntity<List<String>> getFileTypes(@PathVariable UUID fileId) {
    return ResponseEntity.ok(conversationQueryService.getDistinctFileTypes(fileId));
  }

  /** Returns the distinct nDPI risk type strings present in at-risk conversations for this file. */
  @GetMapping("/{fileId}/risk-types")
  @Operation(summary = "List distinct nDPI risk types for a file")
  public ResponseEntity<List<String>> getRiskTypes(@PathVariable UUID fileId) {
    return ResponseEntity.ok(conversationQueryService.getDistinctRiskTypes(fileId));
  }

  /** Returns the distinct custom signature rule names triggered for this file. */
  @GetMapping("/{fileId}/custom-signatures")
  @Operation(summary = "List distinct custom signature rule names for a file")
  public ResponseEntity<List<String>> getCustomSignatures(
      @PathVariable UUID fileId, @RequestParam(required = false) UUID networkId) {
    return ResponseEntity.ok(conversationQueryService.getDistinctCustomSignatures(fileId, networkId));
  }

  @GetMapping("/{fileId}/attack-options")
  @Operation(summary = "The ATT&CK tactics and techniques this capture's IDS alerts are tagged with (#1480)")
  public ResponseEntity<List<com.tracepcap.conversation.service.AttackConversationFilter.Option>> getAttackOptions(
      @PathVariable UUID fileId) {
    return ResponseEntity.ok(attackFilter.options(fileId));
  }

  /** Returns the distinct Suricata IDS alert strings present for this file. */
  @GetMapping("/{fileId}/suricata-alerts")
  @Operation(summary = "List distinct Suricata IDS alerts for a file")
  public ResponseEntity<List<String>> getSuricataAlerts(@PathVariable UUID fileId) {
    return ResponseEntity.ok(conversationQueryService.getDistinctSuricataAlerts(fileId));
  }

  /**
   * Returns the distinct country codes seen in external IPs for this file, as "CC|Country" strings.
   */
  @GetMapping("/{fileId}/countries")
  @Operation(summary = "List distinct country codes seen in external IPs for a file")
  public ResponseEntity<List<String>> getCountries(@PathVariable UUID fileId) {
    return ResponseEntity.ok(conversationQueryService.getDistinctCountries(fileId));
  }

  /**
   * Returns the distinct IP addresses (src and dst) seen in this file's conversations. Computed
   * server-side so the monitor IP-drift panel no longer pulls every conversation row (which
   * truncated at a fixed pageSize cap) just to derive the address set.
   */
  @GetMapping("/{fileId}/distinct-ips")
  @Operation(summary = "List distinct IP addresses (src and dst) for a file")
  public ResponseEntity<List<String>> getDistinctIps(@PathVariable UUID fileId) {
    return ResponseEntity.ok(conversationQueryService.getDistinctIps(fileId));
  }

  /** Returns the distinct application names present in this file's conversations. */
  @GetMapping("/{fileId}/distinct-apps")
  @Operation(summary = "List distinct application names for a file")
  public ResponseEntity<List<String>> getDistinctApps(@PathVariable UUID fileId) {
    return ResponseEntity.ok(conversationQueryService.getDistinctApps(fileId));
  }

  /** Returns the distinct L7 (tshark) protocol names present in this file's conversations. */
  @GetMapping("/{fileId}/distinct-protocols")
  @Operation(summary = "List distinct L7 protocol names for a file")
  public ResponseEntity<List<String>> getDistinctProtocols(@PathVariable UUID fileId) {
    return ResponseEntity.ok(conversationQueryService.getDistinctProtocols(fileId));
  }

  /** Export all matching conversations as CSV (no pagination, same filters as listing) */
  @AuditedAccess
  @GetMapping("/{fileId}/export")
  @Operation(summary = "Export filtered conversations as CSV")
  public void exportConversations(
      @PathVariable UUID fileId,
      @RequestParam(required = false) String ip,
      @RequestParam(required = false) Integer port,
      @RequestParam(required = false) String protocols,
      @RequestParam(required = false) String l7Protocols,
      @RequestParam(required = false) String apps,
      @RequestParam(required = false) String categories,
      @RequestParam(required = false) Boolean hasRisks,
      @RequestParam(required = false) String fileTypes,
      @RequestParam(required = false) String riskTypes,
      @RequestParam(required = false) String customSignatures,
      @RequestParam(required = false) String suricataAlerts,
      @RequestParam(required = false) String attack,
      @RequestParam(required = false) String payloadContains,
      @RequestParam(required = false) String sortBy,
      @RequestParam(required = false) String sortDir,
      @RequestParam(required = false) String search,
      @RequestParam(required = false) String deviceTypes,
      @RequestParam(required = false) String countries,
      @RequestParam(required = false) String srcIp,
      @RequestParam(required = false) String dstIp,
      @RequestParam(required = false) String outcomes,
      @RequestParam(required = false) Boolean fragmented,
      @Parameter(description = "The zone to write times in (an IANA name or UTC, #1403); UTC when absent")
          @RequestParam(required = false)
          String timeZone,
      HttpServletResponse response)
      throws IOException {
    permissionService.require(PermissionAction.EXPORT_PACKETS);
    java.time.ZoneId zone = com.tracepcap.common.time.ServerTime.viewerZone(timeZone);

    ConversationFilterParams params =
        buildFilterParams(
            ip,
            port,
            protocols,
            l7Protocols,
            apps,
            categories,
            hasRisks,
            fileTypes,
            riskTypes,
            customSignatures,
            suricataAlerts,
            payloadContains,
            sortBy,
            sortDir,
            search,
            deviceTypes,
            countries,
            srcIp,
            dstIp,
            outcomes,
            fragmented);
    params = withAttack(params, fileId, attack);
    List<ConversationResponse> rows = conversationQueryService.getConversationsForExport(fileId, params);

    response.setContentType("text/csv");
    response.setHeader("Content-Disposition", "attachment; filename=\"conversations.csv\"");

    PrintWriter writer = response.getWriter();
    writer.println(
        "srcIp,srcPort,dstIp,dstPort,protocol,appName,category,hostname,packetCount,totalBytes,durationMs,startTime,endTime,flowRisks,customSignatures,suricataAlerts");
    for (ConversationResponse r : rows) {
      String flowRisksValue = r.getFlowRisks() != null ? String.join("; ", r.getFlowRisks()) : "";
      String customSigsValue =
          r.getCustomSignatures() != null ? String.join("; ", r.getCustomSignatures()) : "";
      String suricataAlertsValue =
          r.getSuricataAlerts() != null ? String.join("; ", r.getSuricataAlerts()) : "";
      writer.printf(
          "%s,%s,%s,%s,%s,%s,%s,%s,%d,%d,%d,%s,%s,%s,%s,%s%n",
          escapeCsv(r.getSrcIp()),
          escapeCsv(r.getSrcPort()),
          escapeCsv(r.getDstIp()),
          escapeCsv(r.getDstPort()),
          escapeCsv(r.getProtocol()),
          escapeCsv(r.getAppName()),
          escapeCsv(r.getCategory()),
          escapeCsv(r.getHostname()),
          r.getPacketCount(),
          r.getTotalBytes(),
          r.getDurationMs(),
          r.getStartTime() != null ? escapeCsv(com.tracepcap.common.time.ServerTime.iso(r.getStartTime(), zone)) : "",
          r.getEndTime() != null ? escapeCsv(com.tracepcap.common.time.ServerTime.iso(r.getEndTime(), zone)) : "",
          escapeCsv(flowRisksValue),
          escapeCsv(customSigsValue),
          escapeCsv(suricataAlertsValue));
    }
    writer.flush();
  }

  /** Export all matching conversations as PCAP (no pagination, same filters as listing) */
  @AuditedAccess
  @GetMapping("/{fileId}/export-pcap")
  @Operation(summary = "Export filtered conversations as PCAP")
  public void exportConversationsAsPcap(
      @PathVariable UUID fileId,
      @RequestParam(required = false) String ip,
      @RequestParam(required = false) Integer port,
      @RequestParam(required = false) String protocols,
      @RequestParam(required = false) String l7Protocols,
      @RequestParam(required = false) String apps,
      @RequestParam(required = false) String categories,
      @RequestParam(required = false) Boolean hasRisks,
      @RequestParam(required = false) String fileTypes,
      @RequestParam(required = false) String riskTypes,
      @RequestParam(required = false) String customSignatures,
      @RequestParam(required = false) String suricataAlerts,
      @RequestParam(required = false) String attack,
      @RequestParam(required = false) String payloadContains,
      @RequestParam(required = false) String sortBy,
      @RequestParam(required = false) String sortDir,
      @RequestParam(required = false) String search,
      @RequestParam(required = false) String deviceTypes,
      @RequestParam(required = false) String countries,
      @RequestParam(required = false) String srcIp,
      @RequestParam(required = false) String dstIp,
      @RequestParam(required = false) String outcomes,
      @RequestParam(required = false) Boolean fragmented,
      HttpServletResponse response)
      throws IOException {
    permissionService.require(PermissionAction.EXPORT_PACKETS);

    ConversationFilterParams params =
        buildFilterParams(
            ip,
            port,
            protocols,
            l7Protocols,
            apps,
            categories,
            hasRisks,
            fileTypes,
            riskTypes,
            customSignatures,
            suricataAlerts,
            payloadContains,
            sortBy,
            sortDir,
            search,
            deviceTypes,
            countries,
            srcIp,
            dstIp,
            outcomes,
            fragmented);
    params = withAttack(params, fileId, attack);

    String filename = conversationQueryService.getBulkPcapFilename(fileId);
    response.setContentType("application/vnd.tcpdump.pcap");
    response.setHeader("Content-Disposition", "attachment; filename=\"" + filename + "\"");

    try (OutputStream out = response.getOutputStream()) {
      conversationQueryService.exportConversationsAsPcap(fileId, params, out);
    }
  }

  /** Reconstruct the full TCP/UDP session for a conversation and decode the application payload. */
  @GetMapping("/detail/{conversationId}/session")
  @Operation(summary = "Reconstruct TCP/UDP session with application-layer payload decoding")
  public ResponseEntity<SessionResponse> getSession(@PathVariable UUID conversationId) {
    log.info("GET /api/conversations/detail/{}/session", conversationId);
    return ResponseEntity.ok(sessionReconstructionService.reconstruct(conversationId));
  }

  /** Get detailed conversation info including all packets */
  @GetMapping("/detail/{conversationId}")
  @Operation(summary = "Get conversation details with packet stream")
  public ResponseEntity<ConversationDetailResponse> getConversationDetail(
      @PathVariable UUID conversationId,
      @Parameter(description = "View in this network (#925): adds its own detection rules' matches")
          @RequestParam(required = false)
          UUID networkId) {
    log.info("GET /api/conversations/detail/{}", conversationId);
    return ResponseEntity.ok(conversationQueryService.getConversationDetail(conversationId, networkId));
  }

  /** Export a single conversation as a PCAP file filtered from the original capture. */
  @AuditedAccess
  @GetMapping("/detail/{conversationId}/export-pcap")
  @Operation(summary = "Export a single conversation as PCAP")
  public void exportConversationAsPcap(
      @PathVariable UUID conversationId, HttpServletResponse response) throws IOException {
    permissionService.require(PermissionAction.EXPORT_PACKETS);
    log.info("GET /api/conversations/detail/{}/export-pcap", conversationId);
    String filename = conversationQueryService.getConversationPcapFilename(conversationId);
    response.setContentType("application/vnd.tcpdump.pcap");
    response.setHeader("Content-Disposition", "attachment; filename=\"" + filename + "\"");
    try (OutputStream out = response.getOutputStream()) {
      conversationQueryService.exportConversationAsPcap(conversationId, out);
    }
  }

  /** The ATT&CK filter (#1480), resolved to this capture's tagged rules and their alert labels. */
  private ConversationFilterParams withAttack(ConversationFilterParams params, UUID fileId, String attack) {
    List<String> ids = splitComma(attack);
    if (ids.isEmpty()) return params;
    var sids = attackFilter.sids(fileId, ids);
    return params.toBuilder()
        .attackSids(sids)
        .attackSignatures(attackFilter.alertLabels(fileId, sids))
        .attackDetectionRules(attackFilter.detectionRuleNames(fileId, ids))
        .build();
  }

  /** Shared helper — builds a {@link ConversationFilterParams} from raw request parameters. */
  private static ConversationFilterParams buildFilterParams(
      String ip,
      Integer port,
      String protocols,
      String l7Protocols,
      String apps,
      String categories,
      Boolean hasRisks,
      String fileTypes,
      String riskTypes,
      String customSignatures,
      String suricataAlerts,
      String payloadContains,
      String sortBy,
      String sortDir,
      String search,
      String deviceTypes,
      String countries,
      String srcIp,
      String dstIp,
      String outcomes,
      Boolean fragmented) {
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
        .outcomes(splitComma(outcomes).stream().map(o -> o.toUpperCase(java.util.Locale.ROOT)).toList())
        .fragmented(fragmented)
        .sortBy(sortBy)
        .sortDir(sortDir)
        .build();
  }

  private static List<String> splitComma(String value) {
    if (value == null || value.isBlank()) return List.of();
    return Arrays.stream(value.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList();
  }

  /**
   * Escapes a value for safe inclusion in a CSV field. Fields containing commas, double-quotes, or
   * newlines are wrapped in double-quotes, and any embedded double-quotes are doubled per RFC 4180.
   */
  private static String escapeCsv(Object value) {
    if (value == null) return "";
    String s = value.toString();
    if (s.contains(",") || s.contains("\"") || s.contains("\n") || s.contains("\r")) {
      return "\"" + s.replace("\"", "\"\"") + "\"";
    }
    return s;
  }
}
