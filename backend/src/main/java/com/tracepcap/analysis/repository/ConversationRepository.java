package com.tracepcap.analysis.repository;

import com.tracepcap.analysis.dto.ConversationFilterParams;
import com.tracepcap.analysis.entity.ConversationEntity;
import com.tracepcap.analysis.entity.HostClassificationEntity;
import com.tracepcap.analysis.entity.IdsAlertEntity;
import com.tracepcap.analysis.entity.IpGeoInfoEntity;
import com.tracepcap.analysis.entity.PacketEntity;
import jakarta.persistence.criteria.Predicate;
import jakarta.persistence.criteria.Subquery;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.UUID;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

@Repository
public interface ConversationRepository
    extends JpaRepository<ConversationEntity, UUID>, JpaSpecificationExecutor<ConversationEntity> {

  List<ConversationEntity> findByFileId(UUID fileId);

  /** The first page of a file's rows in id order: {@code InPages}. */
  List<ConversationEntity> findByFileIdOrderByIdAsc(UUID fileId, org.springframework.data.domain.Limit limit);

  /** The page after {@code after}: {@code InPages}. */
  List<ConversationEntity> findByFileIdAndIdGreaterThanOrderByIdAsc(
      UUID fileId, UUID after, org.springframework.data.domain.Limit limit);

  long countByFileId(UUID fileId);

  /** All conversations in a file in which the given IP is either endpoint (initiator or peer). */
  /** Each conversation's MAC and address on both ends, its start and end, and packet count: when a MAC used an address. */
  @Query(
      "SELECT c.srcMac, c.srcIp, c.dstMac, c.dstIp, c.startTime, c.endTime, c.packetCount FROM ConversationEntity c"
          + " WHERE c.file.id = :fileId AND (c.srcMac IS NOT NULL OR c.dstMac IS NOT NULL)")
  List<Object[]> findMacUseByFileId(@Param("fileId") UUID fileId);

  @Query(
      "SELECT c FROM ConversationEntity c WHERE c.file.id = :fileId"
          + " AND (c.srcIp = :ip OR c.dstIp = :ip)"
          + " ORDER BY c.packetCount DESC")
  List<ConversationEntity> findByFileIdAndIp(
      @Param("fileId") UUID fileId, @Param("ip") String ip);

  /** The same, at most a page of them: a C2 on a scan capture can have 200k conversations. */
  @Query(
      "SELECT c FROM ConversationEntity c WHERE c.file.id = :fileId"
          + " AND (c.srcIp = :ip OR c.dstIp = :ip)"
          + " ORDER BY c.packetCount DESC")
  List<ConversationEntity> findByFileIdAndIp(
      @Param("fileId") UUID fileId, @Param("ip") String ip, org.springframework.data.domain.Pageable page);

  /** Start and end of every conversation the IP took part in, earliest first (#918 item 3). */
  @Query(
      "SELECT c.startTime, c.endTime FROM ConversationEntity c WHERE c.file.id = :fileId"
          + " AND (c.srcIp = :ip OR c.dstIp = :ip) ORDER BY c.startTime")
  List<Object[]> findTimesByFileIdAndIp(@Param("fileId") UUID fileId, @Param("ip") String ip);

  /**
   * TLS client fingerprints (JA3) of the connections this IP opened, with when (#918 slice 4b).
   * Rows: start time, JA3. An unknown initiator counts when the IP is the lower-port side.
   */
  @Query(
      "SELECT c.startTime, c.ja3Client FROM ConversationEntity c WHERE c.file.id = :fileId"
          + " AND c.ja3Client IS NOT NULL AND (c.initiatorIp = :ip"
          + " OR (c.initiatorIp IS NULL AND c.srcIp = :ip))")
  List<Object[]> findClientJa3ByFileIdAndIp(@Param("fileId") UUID fileId, @Param("ip") String ip);

  /** Returns the distinct detected file types present in packets for the given file. */
  @Query(
      "SELECT DISTINCT p.detectedFileType FROM PacketEntity p"
          + " WHERE p.file.id = :fileId AND p.detectedFileType IS NOT NULL"
          + " ORDER BY p.detectedFileType")
  List<String> findDistinctFileTypesByFileId(@Param("fileId") UUID fileId);

  /**
   * Batched count of the distinct security-signal values present per file — the union across nDPI
   * flow risks, custom signatures, Suricata IDS alerts (three array columns on {@code conversations})
   * and detected file types (from {@code packets}). Mirrors the four signals surfaced in the monitor
   * Security tab; used to populate the per-snapshot absolute posture count without an N+1 fan-out.
   *
   * <p>Returns rows of {@code (file_id, count)}; files with no signals are simply absent.
   *
   * <p>Uses {@code UNION ALL} with per-category {@code DISTINCT} (rather than a global {@code UNION})
   * so each of the four categories is counted independently. This matches the frontend badge, which
   * sums the four category set sizes — a value shared across two categories (e.g. a file type equal
   * to a risk name) must count once per category, not be globally de-duplicated.
   */
  @Query(
      value =
          "SELECT file_id, COUNT(*) AS cnt FROM ("
              + "  SELECT DISTINCT c.file_id, unnest(c.flow_risks) AS v FROM conversations c"
              + "    WHERE c.file_id IN (:fileIds) AND c.flow_risks IS NOT NULL"
              + "  UNION ALL"
              + "  SELECT DISTINCT c.file_id, unnest(c.custom_signatures) AS v FROM conversations c"
              + "    WHERE c.file_id IN (:fileIds) AND c.custom_signatures IS NOT NULL"
              + "  UNION ALL"
              + "  SELECT DISTINCT c.file_id, unnest(c.suricata_alerts) AS v FROM conversations c"
              + "    WHERE c.file_id IN (:fileIds) AND c.suricata_alerts IS NOT NULL"
              + "  UNION ALL"
              + "  SELECT DISTINCT p.file_id, p.detected_file_type AS v FROM packets p"
              + "    WHERE p.file_id IN (:fileIds) AND p.detected_file_type IS NOT NULL"
              + ") sigs"
              + " WHERE v IS NOT NULL AND btrim(v) <> ''"
              + " GROUP BY file_id",
      nativeQuery = true)
  List<Object[]> countSecuritySignalsByFileIds(@Param("fileIds") List<UUID> fileIds);

  /**
   * Returns only conversations that have at least one nDPI risk flag, custom signature match, or
   * Suricata IDS alert — matching the {@code hasRisks} Specification predicate in {@link #buildSpec}.
   */
  @Query(
      value =
          "SELECT * FROM conversations WHERE file_id = :fileId"
              + " AND ((flow_risks IS NOT NULL AND array_length(flow_risks, 1) > 0)"
              + " OR (custom_signatures IS NOT NULL AND array_length(custom_signatures, 1) > 0)"
              + " OR ids_alerts_risky(suricata_alerts))",
      nativeQuery = true)
  List<ConversationEntity> findByFileIdWithRisks(@Param("fileId") UUID fileId);

  /** Packets and bytes per application, for the analysis summary: [app, packets, bytes]. */
  @Query(
      value =
          "SELECT app_name, SUM(packet_count), SUM(total_bytes) FROM conversations"
              + " WHERE file_id = :fileId AND app_name IS NOT NULL AND app_name !~ '^\\s*$'"
              + " GROUP BY app_name ORDER BY app_name",
      nativeQuery = true)
  List<Object[]> sumTrafficByApp(@Param("fileId") UUID fileId);

  /** Packets and bytes per category: [category, packets, bytes]. Blank categories are left out. */
  @Query(
      value =
          "SELECT category, SUM(packet_count), SUM(total_bytes) FROM conversations"
              + " WHERE file_id = :fileId AND category IS NOT NULL AND category !~ '^\\s*$'"
              + " GROUP BY category",
      nativeQuery = true)
  List<Object[]> sumTrafficByCategory(@Param("fileId") UUID fileId);

  /** The file's tshark protocols, as stored (the caller normalises them). */
  @Query(
      value =
          "SELECT DISTINCT tshark_protocol FROM conversations"
              + " WHERE file_id = :fileId AND tshark_protocol IS NOT NULL AND tshark_protocol !~ '^\\s*$'",
      nativeQuery = true)
  List<String> findDistinctTsharkProtocols(@Param("fileId") UUID fileId);

  /** Conversations with a risk flag, custom signature or IDS alert (as {@link #findByFileIdWithRisks}). */
  @Query(
      value =
          "SELECT COUNT(*) FROM conversations WHERE file_id = :fileId"
              + " AND ((flow_risks IS NOT NULL AND array_length(flow_risks, 1) > 0)"
              + " OR (custom_signatures IS NOT NULL AND array_length(custom_signatures, 1) > 0)"
              + " OR (suricata_alerts IS NOT NULL AND array_length(suricata_alerts, 1) > 0))",
      nativeQuery = true)
  long countWithSecuritySignals(@Param("fileId") UUID fileId);

  /** The custom rules that matched anything in the file, sorted. */
  @Query(
      value =
          "SELECT DISTINCT s FROM conversations c, unnest(c.custom_signatures) AS s"
              + " WHERE c.file_id = :fileId AND s IS NOT NULL ORDER BY s",
      nativeQuery = true)
  List<String> findTriggeredCustomRules(@Param("fileId") UUID fileId);

  /**
   * Every address in the file with one port it used: [ip, port]. The port is from the address's
   * earliest conversation. Sorted as text: the caller sorts them as addresses.
   */
  @Query(
      value =
          "SELECT DISTINCT ON (ip) ip, port FROM ("
              + "  SELECT src_ip AS ip, src_port AS port, start_time FROM conversations WHERE file_id = :fileId"
              + "  UNION ALL"
              + "  SELECT dst_ip, dst_port, start_time FROM conversations WHERE file_id = :fileId"
              + ") ends WHERE ip IS NOT NULL ORDER BY ip, start_time, port",
      nativeQuery = true)
  List<Object[]> findEndpointsByFileId(@Param("fileId") UUID fileId);

  /** Returns the top-N conversations for a file, ordered by total bytes descending. */
  @Query("SELECT c FROM ConversationEntity c WHERE c.file.id = :fileId ORDER BY c.totalBytes DESC")
  List<ConversationEntity> findTopByFileIdOrderByTotalBytesDesc(
      @Param("fileId") UUID fileId, Pageable pageable);

  /**
   * Returns at-risk conversations for a file, capped to a limit, ordered by risk count then bytes.
   * Uses native query because JPQL cannot express array_length.
   */
  @Query(
      value =
          "SELECT * FROM conversations WHERE file_id = :fileId"
              + " AND flow_risks IS NOT NULL AND array_length(flow_risks, 1) > 0"
              + " ORDER BY array_length(flow_risks, 1) DESC, total_bytes DESC"
              + " LIMIT :lim",
      nativeQuery = true)
  List<ConversationEntity> findAtRiskByFileIdLimited(
      @Param("fileId") UUID fileId, @Param("lim") int lim);

  /**
   * Returns the top-N at-risk conversations for a file, ordered by risk count descending then bytes
   * descending. Used for guaranteed risk-slot selection in story prompt construction.
   */
  @Query(
      value =
          "SELECT * FROM conversations WHERE file_id = :fileId"
              + " AND flow_risks IS NOT NULL AND array_length(flow_risks, 1) > 0"
              + " ORDER BY array_length(flow_risks, 1) DESC, total_bytes DESC"
              + " LIMIT :lim",
      nativeQuery = true)
  List<ConversationEntity> findTopAtRiskByFileId(
      @Param("fileId") UUID fileId, @Param("lim") int lim);

  /** Conversations whose packets arrived in IP fragments (#345). */
  @Query(
      value = "SELECT COUNT(*) FROM conversations WHERE file_id = :fileId AND fragmented_packets > 0",
      nativeQuery = true)
  long countFragmentedByFileId(@Param("fileId") UUID fileId);

  /** Total count of at-risk conversations for a file (used for prompt summary line). */
  @Query(
      value =
          "SELECT COUNT(*) FROM conversations WHERE file_id = :fileId"
              + " AND flow_risks IS NOT NULL AND array_length(flow_risks, 1) > 0",
      nativeQuery = true)
  long countAtRiskByFileId(@Param("fileId") UUID fileId);

  /** Aggregated category → total packet count for a file (avoids loading full entities). */
  @Query(
      "SELECT c.category, SUM(c.packetCount) FROM ConversationEntity c"
          + " WHERE c.file.id = :fileId AND c.category IS NOT NULL AND c.category <> ''"
          + " GROUP BY c.category ORDER BY SUM(c.packetCount) DESC")
  List<Object[]> findCategoryDistributionByFileId(@Param("fileId") UUID fileId);

  /** Aggregated application stats (appName, packetCount, bytes) for a file. */
  @Query(
      "SELECT c.appName, SUM(c.packetCount), SUM(c.totalBytes) FROM ConversationEntity c"
          + " WHERE c.file.id = :fileId AND c.appName IS NOT NULL AND c.appName <> ''"
          + " GROUP BY c.appName ORDER BY SUM(c.totalBytes) DESC")
  List<Object[]> findApplicationStatsByFileId(@Param("fileId") UUID fileId);

  /** Aggregated L7 protocol stats (tsharkProtocol, packetCount, bytes) for a file. */
  @Query(
      "SELECT c.tsharkProtocol, SUM(c.packetCount), SUM(c.totalBytes) FROM ConversationEntity c"
          + " WHERE c.file.id = :fileId"
          + " AND c.tsharkProtocol IS NOT NULL AND c.tsharkProtocol <> ''"
          + " GROUP BY c.tsharkProtocol ORDER BY SUM(c.totalBytes) DESC")
  List<Object[]> findL7ProtocolStatsByFileId(@Param("fileId") UUID fileId);

  /**
   * Lightweight edge data for topology diagrams. Returns (srcIp, dstIp, protocol, sumBytes,
   * sumPackets), ordered by sumBytes DESC.
   */
  @Query(
      "SELECT c.srcIp, c.dstIp, c.protocol, SUM(c.totalBytes), SUM(c.packetCount)"
          + " FROM ConversationEntity c WHERE c.file.id = :fileId"
          + " GROUP BY c.srcIp, c.dstIp, c.protocol ORDER BY SUM(c.totalBytes) DESC")
  List<Object[]> findEdgeDataForDiagramByFileId(@Param("fileId") UUID fileId, Pageable pageable);

  /** Conversations that have TLS metadata (JA3 hashes or certificate info). */
  @Query(
      "SELECT c FROM ConversationEntity c WHERE c.file.id = :fileId"
          + " AND (c.ja3Client IS NOT NULL OR c.tlsIssuer IS NOT NULL"
          + " OR c.tlsSubject IS NOT NULL)"
          + " ORDER BY c.totalBytes DESC")
  List<ConversationEntity> findConversationsWithTlsByFileId(
      @Param("fileId") UUID fileId, Pageable pageable);

  /** Distinct HTTP user-agent strings seen in a file (unnested from array column). */
  @Query(
      value =
          "SELECT DISTINCT unnest(http_user_agents) AS ua"
              + " FROM conversations WHERE file_id = :fileId"
              + " AND http_user_agents IS NOT NULL"
              + " AND array_length(http_user_agents, 1) > 0"
              + " ORDER BY ua",
      nativeQuery = true)
  List<String> findDistinctHttpUserAgentsByFileId(@Param("fileId") UUID fileId);

  /** Per-protocol total conversation count vs. at-risk count for a file. */
  @Query(
      value =
          "SELECT protocol, COUNT(*) AS total,"
              + " SUM(CASE WHEN flow_risks IS NOT NULL AND array_length(flow_risks,1) > 0"
              + "     THEN 1 ELSE 0 END) AS at_risk"
              + " FROM conversations WHERE file_id = :fileId"
              + " GROUP BY protocol ORDER BY total DESC",
      nativeQuery = true)
  List<Object[]> findProtocolRiskMatrixByFileId(@Param("fileId") UUID fileId);

  /** Count of conversations with no detected application name for a file. */
  @Query(
      value =
          "SELECT COUNT(*) FROM conversations"
              + " WHERE file_id = :fileId AND (app_name IS NULL OR app_name = '')",
      nativeQuery = true)
  long countUnknownAppByFileId(@Param("fileId") UUID fileId);

  /** Total packet count across all conversations for a file. */
  @Query(
      "SELECT COALESCE(SUM(c.packetCount), 0) FROM ConversationEntity c"
          + " WHERE c.file.id = :fileId")
  long sumPacketsByFileId(@Param("fileId") UUID fileId);

  /** Total byte count across all conversations for a file. */
  @Query(
      "SELECT COALESCE(SUM(c.totalBytes), 0) FROM ConversationEntity c"
          + " WHERE c.file.id = :fileId")
  long sumTotalBytesByFileId(@Param("fileId") UUID fileId);

  /**
   * A page of a file's TLS conversations (#1486), keyset by id: any with a certificate, a version, or
   * a client fingerprint, so a TLS 1.3 or resumed session without a certificate counts too.
   */
  @Query(
      "SELECT c FROM ConversationEntity c WHERE c.file.id = :fileId"
          + " AND (c.tlsIssuer IS NOT NULL OR c.tlsVersion IS NOT NULL OR c.ja3Client IS NOT NULL OR c.ja4Client IS NOT NULL)"
          + " ORDER BY c.id")
  List<ConversationEntity> findTlsFirstPage(
      @Param("fileId") UUID fileId, org.springframework.data.domain.Limit limit);

  /** The page after {@code after}. */
  @Query(
      "SELECT c FROM ConversationEntity c WHERE c.file.id = :fileId AND c.id > :after"
          + " AND (c.tlsIssuer IS NOT NULL OR c.tlsVersion IS NOT NULL OR c.ja3Client IS NOT NULL OR c.ja4Client IS NOT NULL)"
          + " ORDER BY c.id")
  List<ConversationEntity> findTlsPageAfter(
      @Param("fileId") UUID fileId, @Param("after") UUID after, org.springframework.data.domain.Limit limit);

  /** All conversations for a file that have TLS certificate data (for anomaly aggregation). */
  @Query(
      "SELECT c FROM ConversationEntity c WHERE c.file.id = :fileId"
          + " AND c.tlsIssuer IS NOT NULL")
  List<ConversationEntity> findTlsConversationsByFileId(@Param("fileId") UUID fileId);

  /**
   * Returns flow tuples (srcIp, dstIp, dstPort, protocol, appName, startTime) for groups that have
   * at least 3 conversations, ordered for efficient beacon detection grouping.
   */
  @Query(
      value =
          "SELECT src_ip, dst_ip, dst_port, protocol, app_name, start_time"
              + " FROM conversations"
              + " WHERE file_id = :fileId"
              + "   AND (src_ip, COALESCE(dst_ip,''), COALESCE(CAST(dst_port AS text),''), protocol) IN ("
              + "     SELECT src_ip, COALESCE(dst_ip,''), COALESCE(CAST(dst_port AS text),''), protocol"
              + "     FROM conversations WHERE file_id = :fileId"
              + "     GROUP BY src_ip, dst_ip, dst_port, protocol HAVING COUNT(*) >= 3"
              + "   )"
              + " ORDER BY src_ip, dst_ip, dst_port, protocol, start_time",
      nativeQuery = true)
  List<Object[]> findFlowsForBeaconDetection(@Param("fileId") UUID fileId);

  /** Returns the distinct risk type strings present across all at-risk conversations for a file. */
  @Query(
      value =
          "SELECT DISTINCT unnest(flow_risks) AS risk_type"
              + " FROM conversations WHERE file_id = :fileId"
              + " AND flow_risks IS NOT NULL AND array_length(flow_risks, 1) > 0"
              + " ORDER BY risk_type",
      nativeQuery = true)
  List<String> findDistinctRiskTypesByFileId(@Param("fileId") UUID fileId);

  /**
   * Distinct IP addresses (both source and destination) seen in a file's conversations. Computed
   * server-side so callers that only need the IP set — e.g. the monitor IP-drift panel — never pull
   * the full conversation rows (which previously truncated at a fixed pageSize cap).
   */
  @Query(
      value =
          "SELECT DISTINCT ip FROM ("
              + "  SELECT src_ip AS ip FROM conversations WHERE file_id = :fileId AND src_ip IS NOT NULL"
              // UNION ALL (not UNION): the outer SELECT DISTINCT already dedups, so the inner
              // set-union's implicit dedup would be redundant work.
              + "  UNION ALL"
              + "  SELECT dst_ip AS ip FROM conversations WHERE file_id = :fileId AND dst_ip IS NOT NULL"
              + ") ips ORDER BY ip",
      nativeQuery = true)
  List<String> findDistinctIpsByFileId(@Param("fileId") UUID fileId);

  /** Distinct application names present in a file's conversations. */
  @Query(
      "SELECT DISTINCT c.appName FROM ConversationEntity c"
          + " WHERE c.file.id = :fileId AND c.appName IS NOT NULL AND c.appName <> ''"
          + " ORDER BY c.appName")
  List<String> findDistinctAppNamesByFileId(@Param("fileId") UUID fileId);

  /** Distinct L7 (tshark) protocol names present in a file's conversations. */
  @Query(
      "SELECT DISTINCT c.tsharkProtocol FROM ConversationEntity c"
          + " WHERE c.file.id = :fileId AND c.tsharkProtocol IS NOT NULL AND c.tsharkProtocol <> ''"
          + " ORDER BY c.tsharkProtocol")
  List<String> findDistinctProtocolsByFileId(@Param("fileId") UUID fileId);

  /**
   * For each distinct risk type in the file, returns aggregate stats: [risk_type,
   * conversation_count, total_bytes, distinct_src_ips, distinct_dst_ips]. Used to build risk-type
   * cluster summaries for the story prompt.
   */
  @Query(
      value =
          "SELECT r.risk_type,"
              + "  COUNT(*) AS conv_count,"
              + "  SUM(c.total_bytes) AS total_bytes,"
              + "  COUNT(DISTINCT c.src_ip) AS distinct_src_ips,"
              + "  COUNT(DISTINCT c.dst_ip) AS distinct_dst_ips"
              + " FROM conversations c,"
              + "   unnest(c.flow_risks) AS r(risk_type)"
              + " WHERE c.file_id = :fileId"
              + "   AND c.flow_risks IS NOT NULL AND array_length(c.flow_risks, 1) > 0"
              + " GROUP BY r.risk_type"
              + " ORDER BY conv_count DESC",
      nativeQuery = true)
  List<Object[]> findRiskTypeStatsByFileId(@Param("fileId") UUID fileId);

  /**
   * Returns the single highest-bytes conversation that contains the given risk type. Used for
   * diversity-aware example selection in story prompt construction.
   */
  @Query(
      value =
          "SELECT * FROM conversations"
              + " WHERE file_id = :fileId"
              + "   AND flow_risks IS NOT NULL"
              + "   AND :riskType = ANY(flow_risks)"
              + " ORDER BY total_bytes DESC"
              + " LIMIT 1",
      nativeQuery = true)
  List<ConversationEntity> findTopConversationByRiskType(
      @Param("fileId") UUID fileId, @Param("riskType") String riskType);

  /** (file_id, rule name) for every distinct stored custom signature in the files (#925). */
  @Query(
      value =
          "SELECT DISTINCT file_id, unnest(custom_signatures) AS rule_name FROM conversations"
              + " WHERE file_id IN (:fileIds) AND custom_signatures IS NOT NULL",
      nativeQuery = true)
  List<Object[]> findDistinctCustomSignaturesByFileIds(@Param("fileIds") List<UUID> fileIds);

  /** Returns the distinct custom signature rule names triggered for a file. */
  @Query(
      value =
          "SELECT DISTINCT unnest(custom_signatures) AS rule_name"
              + " FROM conversations WHERE file_id = :fileId"
              + " AND custom_signatures IS NOT NULL AND array_length(custom_signatures, 1) > 0"
              + " ORDER BY rule_name",
      nativeQuery = true)
  List<String> findDistinctCustomSignaturesByFileId(@Param("fileId") UUID fileId);

  /** Returns the distinct Suricata IDS alert strings present across a file's conversations. */
  @Query(
      value =
          "SELECT DISTINCT unnest(suricata_alerts) AS alert"
              + " FROM conversations WHERE file_id = :fileId"
              + " AND suricata_alerts IS NOT NULL AND array_length(suricata_alerts, 1) > 0"
              + " ORDER BY alert",
      nativeQuery = true)
  List<String> findDistinctSuricataAlertsByFileId(@Param("fileId") UUID fileId);

  /**
   * Returns fan-out candidates: source IPs connecting to more than 5 distinct destination IPs.
   * Columns: [src_ip, distinct_dst_ips, total_flows]
   */
  @Query(
      value =
          "SELECT src_ip, COUNT(DISTINCT dst_ip) AS distinct_dst_ips, COUNT(*) AS total_flows"
              + " FROM conversations WHERE file_id = :fileId"
              + " GROUP BY src_ip HAVING COUNT(DISTINCT dst_ip) > 5"
              + " ORDER BY distinct_dst_ips DESC",
      nativeQuery = true)
  List<Object[]> findFanOutCandidatesByFileId(@Param("fileId") UUID fileId);

  /**
   * Conversations per pair of hosts and which side opened them, for the capture's vantage point.
   * Columns: [src_ip, dst_ip, conversations, opened_by_src, opened_by_dst]
   */
  @Query(
      value =
          "SELECT src_ip, dst_ip, COUNT(*),"
              + " COUNT(*) FILTER (WHERE initiator_ip = src_ip),"
              + " COUNT(*) FILTER (WHERE initiator_ip = dst_ip)"
              + " FROM conversations WHERE file_id = :fileId GROUP BY src_ip, dst_ip",
      nativeQuery = true)
  List<Object[]> findHostPairsByFileId(@Param("fileId") UUID fileId);

  /** Distinct ports {@code ip} answered on, in conversations another host opened to it. */
  @Query(
      value =
          "SELECT COUNT(DISTINCT CASE WHEN dst_ip = :ip THEN dst_port ELSE src_port END)"
              + " FROM conversations WHERE file_id = :fileId AND initiator_ip IS NOT NULL"
              + " AND initiator_ip <> :ip AND (src_ip = :ip OR dst_ip = :ip)",
      nativeQuery = true)
  long countDistinctAnsweredPorts(@Param("fileId") UUID fileId, @Param("ip") String ip);

  /**
   * One host's conversations by who opened them. Columns: [opened, answered, openers,
   * answered_ports]. An opener that is neither side (bad data) counts in neither opened nor
   * answered; answered_ports matches {@link #countDistinctAnsweredPorts}.
   */
  @Query(
      value =
          "SELECT COUNT(*) FILTER (WHERE initiator_ip = :ip),"
              + " COUNT(*) FILTER (WHERE initiator_ip <> :ip AND initiator_ip IN (src_ip, dst_ip)),"
              + " COUNT(DISTINCT initiator_ip) FILTER"
              + "   (WHERE initiator_ip <> :ip AND initiator_ip IN (src_ip, dst_ip)),"
              // the same ports countDistinctAnsweredPorts counts
              + " COUNT(DISTINCT CASE WHEN dst_ip = :ip THEN dst_port ELSE src_port END) FILTER"
              + "   (WHERE initiator_ip <> :ip)"
              + " FROM conversations WHERE file_id = :fileId AND (src_ip = :ip OR dst_ip = :ip)",
      nativeQuery = true)
  List<Object[]> findHostOpenings(@Param("fileId") UUID fileId, @Param("ip") String ip);

  /**
   * Who opened conversations to any of the targets, the target being the side that didn't open it.
   * Columns: [opener, target, conversations].
   */
  @Query(
      value =
          "SELECT initiator_ip,"
              + " CASE WHEN initiator_ip = src_ip THEN dst_ip ELSE src_ip END AS target, COUNT(*)"
              + " FROM conversations WHERE file_id = :fileId AND initiator_ip IN (src_ip, dst_ip)"
              + " AND (src_ip IN (:targets) OR dst_ip IN (:targets))"
              + " AND CASE WHEN initiator_ip = src_ip THEN dst_ip ELSE src_ip END IN (:targets)"
              + " GROUP BY 1, 2",
      nativeQuery = true)
  List<Object[]> findOpeningsTo(
      @Param("fileId") UUID fileId, @Param("targets") Collection<String> targets);

  /**
   * Each distinct certificate a server presented. The server is the side that didn't open the
   * conversation, or the destination when nobody knows. Columns: [server, port, subject, issuer].
   */
  @Query(
      value =
          "SELECT DISTINCT"
              + " CASE WHEN initiator_ip = dst_ip THEN src_ip ELSE dst_ip END AS server,"
              + " CASE WHEN initiator_ip = dst_ip THEN src_port ELSE dst_port END AS port,"
              + " tls_subject, tls_issuer"
              + " FROM conversations WHERE file_id = :fileId"
              // the rows the old whole-conversation read took
              + " AND tls_issuer IS NOT NULL"
              // the plain columns first, so one server's read uses the address indexes
              + " AND (CAST(:server AS varchar) IS NULL OR ((src_ip = :server OR dst_ip = :server)"
              + "   AND CASE WHEN initiator_ip = dst_ip THEN src_ip ELSE dst_ip END = :server))"
              + " ORDER BY 1, 2, 3, 4",
      nativeQuery = true)
  List<Object[]> findServerCertificates(
      @Param("fileId") UUID fileId, @Param("server") String server);

  /**
   * Returns top senders by total bytes for volume anomaly detection. Columns: [src_ip, total_bytes,
   * flow_count]
   */
  @Query(
      value =
          "SELECT src_ip, SUM(total_bytes) AS total_bytes, COUNT(*) AS flow_count"
              + " FROM conversations WHERE file_id = :fileId"
              + " GROUP BY src_ip ORDER BY total_bytes DESC LIMIT 20",
      nativeQuery = true)
  List<Object[]> findTopSendersByFileId(@Param("fileId") UUID fileId);

  /**
   * Returns long-duration sessions exceeding the given threshold in seconds. Columns: [src_ip,
   * dst_ip, dst_port, protocol, app_name, duration_ms, total_bytes, packet_count]
   */
  @Query(
      value =
          "SELECT src_ip, dst_ip, dst_port, protocol, app_name,"
              + " EXTRACT(EPOCH FROM (end_time - start_time)) * 1000 AS duration_ms,"
              + " total_bytes, packet_count"
              + " FROM conversations WHERE file_id = :fileId"
              + "   AND EXTRACT(EPOCH FROM (end_time - start_time)) > :thresholdSeconds"
              + " ORDER BY duration_ms DESC LIMIT 20",
      nativeQuery = true)
  List<Object[]> findLongSessionsByFileId(
      @Param("fileId") UUID fileId, @Param("thresholdSeconds") long thresholdSeconds);

  // ---------------------------------------------------------------------------
  // Entity-stats aggregation (#436) — authoritative totals + top peers across ALL
  // matching conversations for an APPLICATION or PROTOCOL entity, computed in the
  // DB so the client never fans out page-by-page for large captures.
  // ---------------------------------------------------------------------------

  /**
   * Aggregate totals for an APPLICATION entity: [conversation_count, packet_count, total_bytes].
   */
  @Query(
      value =
          "SELECT COUNT(*), COALESCE(SUM(packet_count), 0), COALESCE(SUM(total_bytes), 0)"
              + " FROM conversations WHERE file_id = :fileId AND app_name = :appName",
      nativeQuery = true)
  List<Object[]> aggregateStatsByApp(@Param("fileId") UUID fileId, @Param("appName") String appName);

  /**
   * Aggregate totals for a PROTOCOL entity: [conversation_count, packet_count, total_bytes]. The
   * {@code variants} list matches the pre-/post-normalisation forms expanded by {@link #buildSpec}.
   */
  @Query(
      value =
          "SELECT COUNT(*), COALESCE(SUM(packet_count), 0), COALESCE(SUM(total_bytes), 0)"
              + " FROM conversations WHERE file_id = :fileId AND tshark_protocol IN (:variants)",
      nativeQuery = true)
  List<Object[]> aggregateStatsByL7Protocol(
      @Param("fileId") UUID fileId, @Param("variants") List<String> variants);

  /**
   * Top peer IPs by total bytes for an APPLICATION entity. Each conversation contributes its bytes
   * to both endpoints, mirroring the previous client-side aggregation. Columns: [ip, bytes].
   */
  @Query(
      value =
          "SELECT ip, SUM(total_bytes) AS bytes FROM ("
              + "  SELECT src_ip AS ip, total_bytes FROM conversations"
              + "    WHERE file_id = :fileId AND app_name = :appName"
              + "  UNION ALL"
              + "  SELECT dst_ip AS ip, total_bytes FROM conversations"
              + "    WHERE file_id = :fileId AND app_name = :appName"
              + ") t WHERE ip IS NOT NULL GROUP BY ip ORDER BY bytes DESC LIMIT :lim",
      nativeQuery = true)
  List<Object[]> findTopPeersByApp(
      @Param("fileId") UUID fileId, @Param("appName") String appName, @Param("lim") int lim);

  /**
   * Top peer IPs by total bytes for a PROTOCOL entity. Columns: [ip, bytes]. See {@link
   * #aggregateStatsByL7Protocol} for the {@code variants} semantics.
   */
  @Query(
      value =
          "SELECT ip, SUM(total_bytes) AS bytes FROM ("
              + "  SELECT src_ip AS ip, total_bytes FROM conversations"
              + "    WHERE file_id = :fileId AND tshark_protocol IN (:variants)"
              + "  UNION ALL"
              + "  SELECT dst_ip AS ip, total_bytes FROM conversations"
              + "    WHERE file_id = :fileId AND tshark_protocol IN (:variants)"
              + ") t WHERE ip IS NOT NULL GROUP BY ip ORDER BY bytes DESC LIMIT :lim",
      nativeQuery = true)
  List<Object[]> findTopPeersByL7Protocol(
      @Param("fileId") UUID fileId, @Param("variants") List<String> variants, @Param("lim") int lim);

  /** Build a JPA Specification from the given filter params plus a mandatory fileId constraint. */
  static Specification<ConversationEntity> buildSpec(UUID fileId, ConversationFilterParams params) {

    return (root, query, cb) -> {
      List<Predicate> predicates = new ArrayList<>();

      // Always restrict to the requested file
      predicates.add(cb.equal(root.get("file").get("id"), fileId));

      if (params == null) {
        return cb.and(predicates.toArray(new Predicate[0]));
      }

      // ── Directional / range dimensions (#512 slice 6) ────────────────────────
      // These moved here from InvestigationService, which built its own Specification over
      // ConversationEntity from the story module — a seam bypass, and a second definition of
      // "filter conversations" that could drift from this one.

      if (params.getSrcIp() != null) {
        predicates.add(cb.equal(root.get("srcIp"), params.getSrcIp()));
      }
      if (params.getDstIp() != null) {
        predicates.add(cb.equal(root.get("dstIp"), params.getDstIp()));
      }
      if (params.getDstPort() != null) {
        predicates.add(cb.equal(root.get("dstPort"), params.getDstPort()));
      }
      if (params.getMinBytes() != null) {
        predicates.add(cb.greaterThanOrEqualTo(root.get("totalBytes"), params.getMinBytes()));
      }
      if (params.getMaxBytes() != null) {
        predicates.add(cb.lessThanOrEqualTo(root.get("totalBytes"), params.getMaxBytes()));
      }
      if (Boolean.TRUE.equals(params.getHasTlsAnomaly())) {
        predicates.add(cb.isNotNull(root.get("tlsIssuer")));
      }
      if (Boolean.TRUE.equals(params.getAppIsNull())) {
        predicates.add(cb.isNull(root.get("appName")));
      }
      if (params.getMinFlows() != null) {
        // Source addresses appearing in at least minFlows conversations in this file.
        var fanOut = query.subquery(String.class);
        var fanOutRoot = fanOut.from(ConversationEntity.class);
        fanOut
            .select(fanOutRoot.get("srcIp"))
            .where(cb.equal(fanOutRoot.get("file").get("id"), fileId))
            .groupBy(fanOutRoot.get("srcIp"))
            .having(cb.greaterThanOrEqualTo(cb.count(fanOutRoot), (long) params.getMinFlows()));
        predicates.add(root.get("srcIp").in(fanOut));
      }

      // IP / hostname free-text
      if (params.getIp() != null && !params.getIp().isBlank()) {
        String pattern = "%" + params.getIp().trim().toLowerCase() + "%";
        predicates.add(
            cb.or(
                cb.like(cb.lower(root.get("srcIp")), pattern),
                cb.like(cb.lower(root.get("dstIp")), pattern),
                cb.like(cb.lower(cb.coalesce(root.get("hostname"), "")), pattern)));
      }

      // Port exact match (srcPort OR dstPort)
      if (params.getPort() != null) {
        predicates.add(
            cb.or(
                cb.equal(root.get("srcPort"), params.getPort()),
                cb.equal(root.get("dstPort"), params.getPort())));
      }

      // Protocol multi-value
      if (params.getProtocols() != null && !params.getProtocols().isEmpty()) {
        predicates.add(root.get("protocol").in(params.getProtocols()));
      }

      // L7 Protocol multi-value — plain SARGable IN predicate.
      // Filter values arrive already normalised (uppercase, "THE " stripped) from the badge labels.
      // For backward-compatibility with data stored before normalisation was introduced, we expand
      // each value to its common pre-normalisation variants on the Java side so no DB-side function
      // is applied to the column and any index on tshark_protocol remains usable.
      if (params.getL7Protocols() != null && !params.getL7Protocols().isEmpty()) {
        predicates.add(root.get("tsharkProtocol").in(expandL7ProtocolVariants(params.getL7Protocols())));
      }

      // Application multi-value
      if (params.getApps() != null && !params.getApps().isEmpty()) {
        predicates.add(root.get("appName").in(params.getApps()));
      }

      // Category multi-value
      if (params.getCategories() != null && !params.getCategories().isEmpty()) {
        predicates.add(root.get("category").in(params.getCategories()));
      }

      // Connection outcome (#1233); UNKNOWN selects the conversations without one.
      if (params.getOutcomes() != null && !params.getOutcomes().isEmpty()) {
        List<String> known =
            params.getOutcomes().stream().filter(o -> !"UNKNOWN".equals(o)).toList();
        List<Predicate> any = new java.util.ArrayList<>();
        if (!known.isEmpty()) any.add(root.get("connectionOutcome").in(known));
        if (params.getOutcomes().contains("UNKNOWN")) any.add(cb.isNull(root.get("connectionOutcome")));
        predicates.add(cb.or(any.toArray(new Predicate[0])));
      }

      // Packets that arrived in IP fragments (#345).
      if (Boolean.TRUE.equals(params.getFragmented())) {
        predicates.add(cb.greaterThan(root.get("fragmentedPackets"), 0));
      }
      // Has flow risks, custom signature, or a Suricata alert that is a risk (severity 1-2, #452:
      // an informational alert alone isn't, as on the map and in the traffic groups)
      if (Boolean.TRUE.equals(params.getHasRisks())) {
        predicates.add(
            cb.or(
                cb.isNotNull(root.get("flowRisks")),
                cb.isNotNull(root.get("customSignatures")),
                cb.isTrue(cb.function("ids_alerts_risky", Boolean.class, root.get("suricataAlerts")))));
      }

      // Risk type filter (nDPI flow risks)
      if (params.getRiskTypes() != null && !params.getRiskTypes().isEmpty()) {
        List<Predicate> riskPreds =
            params.getRiskTypes().stream()
                .map(
                    rt ->
                        cb.greaterThan(
                            cb.function(
                                "array_position",
                                Integer.class,
                                root.get("flowRisks"),
                                cb.literal(rt)),
                            0))
                .collect(java.util.stream.Collectors.toList());
        predicates.add(cb.or(riskPreds.toArray(new Predicate[0])));
      }

      // Custom signature filter
      if (params.getCustomSignatures() != null && !params.getCustomSignatures().isEmpty()) {
        List<Predicate> sigPreds =
            params.getCustomSignatures().stream()
                .map(
                    sig ->
                        cb.greaterThan(
                            cb.function(
                                "array_position",
                                Integer.class,
                                root.get("customSignatures"),
                                cb.literal(sig)),
                            0))
                .collect(java.util.stream.Collectors.toList());
        // Network rules' matches aren't stored on the row (#925 phase 3); they come in as ids.
        if (params.getCustomSignatureMatchIds() != null && !params.getCustomSignatureMatchIds().isEmpty()) {
          sigPreds.add(root.get("id").in(params.getCustomSignatureMatchIds()));
        }
        predicates.add(cb.or(sigPreds.toArray(new Predicate[0])));
      }

      // Suricata IDS alert filter
      if (params.getSuricataAlerts() != null && !params.getSuricataAlerts().isEmpty()) {
        List<Predicate> alertPreds =
            params.getSuricataAlerts().stream()
                .map(
                    alert ->
                        cb.greaterThan(
                            cb.function(
                                "array_position",
                                Integer.class,
                                root.get("suricataAlerts"),
                                cb.literal(alert)),
                            0))
                .collect(java.util.stream.Collectors.toList());
        predicates.add(cb.or(alertPreds.toArray(new Predicate[0])));
      }

      // ATT&CK filter (#1480): the alert labels and rules it resolved to. A conversation matches on
      // a label, or on a recorded alert from one of the rules (a long label loses its sid when cut).
      // Nothing resolved matches nothing.
      if (params.getAttackSignatures() != null || params.getAttackSids() != null
          || params.getAttackDetectionRules() != null) {
        List<Predicate> any = new ArrayList<>();
        if (params.getAttackDetectionRules() != null) {
          params.getAttackDetectionRules().forEach(rule -> any.add(cb.greaterThan(
              cb.function("array_position", Integer.class, root.get("customSignatures"), cb.literal(rule)), 0)));
        }
        if (params.getAttackSignatures() != null) {
          params.getAttackSignatures().forEach(sig -> any.add(cb.greaterThan(
              cb.function("array_position", Integer.class, root.get("suricataAlerts"), cb.literal(sig)), 0)));
        }
        if (params.getAttackSids() != null && !params.getAttackSids().isEmpty()) {
          Subquery<UUID> recorded = query.subquery(UUID.class);
          var alert = recorded.from(IdsAlertEntity.class);
          recorded.select(alert.get("conversationId"))
              .where(cb.and(cb.equal(alert.get("conversationId"), root.get("id")),
                  alert.get("sid").in(params.getAttackSids())));
          any.add(cb.exists(recorded));
        }
        predicates.add(any.isEmpty() ? cb.disjunction() : cb.or(any.toArray(new Predicate[0])));
      }

      // File type multi-value — EXISTS subquery against packets table
      if (params.getFileTypes() != null && !params.getFileTypes().isEmpty()) {
        Subquery<UUID> sub = query.subquery(UUID.class);
        var packet = sub.from(PacketEntity.class);
        sub.select(packet.get("conversation").get("id"))
            .where(
                cb.and(
                    cb.equal(packet.get("conversation").get("id"), root.get("id")),
                    packet.get("detectedFileType").in(params.getFileTypes())));
        predicates.add(cb.exists(sub));
      }

      // Device type filter — srcIp or dstIp is classified with one of the given device types
      if (params.getDeviceTypes() != null && !params.getDeviceTypes().isEmpty()) {
        Subquery<String> deviceTypeSub = query.subquery(String.class);
        var host = deviceTypeSub.from(HostClassificationEntity.class);
        deviceTypeSub
            .select(host.get("ip"))
            .where(
                cb.and(
                    cb.equal(host.get("file").get("id"), fileId),
                    host.get("deviceType").in(params.getDeviceTypes())));

        predicates.add(
            cb.or(root.get("srcIp").in(deviceTypeSub), root.get("dstIp").in(deviceTypeSub)));
      }

      // Country filter — srcIp or dstIp resolves to one of the given country codes
      if (params.getCountries() != null && !params.getCountries().isEmpty()) {
        Subquery<String> countrySub = query.subquery(String.class);
        var geo = countrySub.from(IpGeoInfoEntity.class);
        countrySub.select(geo.get("ip")).where(geo.get("countryCode").in(params.getCountries()));
        predicates.add(cb.or(root.get("srcIp").in(countrySub), root.get("dstIp").in(countrySub)));
      }

      // Payload contains — EXISTS subquery: match hex-encoded payload of any packet
      if (params.getPayloadContains() != null && !params.getPayloadContains().isBlank()) {
        String hexNeedle = toHexNeedle(params.getPayloadContains());
        if (hexNeedle != null && !hexNeedle.isEmpty()) {
          Subquery<UUID> sub = query.subquery(UUID.class);
          var packet = sub.from(PacketEntity.class);
          sub.select(packet.get("conversation").get("id"))
              .where(
                  cb.and(
                      cb.equal(packet.get("conversation").get("id"), root.get("id")),
                      cb.isNotNull(packet.get("payload")),
                      cb.like(packet.get("payload"), "%" + hexNeedle + "%")));
          predicates.add(cb.exists(sub));
        }
      }

      return cb.and(predicates.toArray(new Predicate[0]));
    };
  }

  /**
   * Expands each L7 protocol filter value to its common pre-/post-normalisation variants (as-is,
   * title-case, lower-case, and "The "-prefixed title-case). Kept in one place so the listing
   * Specification and the entity-stats aggregation ({@code apps}/{@code l7Protocols} in #436) apply
   * identical matching. Empty input yields an empty list.
   */
  static List<String> expandL7ProtocolVariants(List<String> l7Protocols) {
    if (l7Protocols == null || l7Protocols.isEmpty()) return List.of();
    return l7Protocols.stream()
        .filter(p -> p != null && !p.isEmpty())
        .flatMap(
            p -> {
              String titleCase = Character.toUpperCase(p.charAt(0)) + p.substring(1).toLowerCase();
              return java.util.stream.Stream.of(p, titleCase, p.toLowerCase(), "The " + titleCase);
            })
        .distinct()
        .collect(java.util.stream.Collectors.toList());
  }

  /**
   * Converts a user-supplied payload pattern to a lowercase hex substring for LIKE matching.
   *
   * <ul>
   *   <li>Inputs starting with {@code 0x}, or containing only hex chars plus spaces/colons, are
   *       treated as hex (separators stripped).
   *   <li>All other inputs are treated as ASCII and each character is converted to its two-digit
   *       hex equivalent.
   * </ul>
   */
  static String toHexNeedle(String input) {
    if (input == null) return null;
    String trimmed = input.trim();
    if (trimmed.isEmpty()) return null;

    // Explicit hex prefix
    if (trimmed.toLowerCase().startsWith("0x")) {
      return trimmed.substring(2).replaceAll("[\\s:\\-]", "").toLowerCase();
    }

    // Looks like space-, colon-, or hyphen-separated hex bytes (e.g. "47 45 54" or "47:45:54")
    if (trimmed.matches("[0-9a-fA-F]{2}([\\s:-][0-9a-fA-F]{2})*")) {
      return trimmed.replaceAll("[\\s:-]", "").toLowerCase();
    }

    // ASCII: convert each character to two-digit hex
    StringBuilder sb = new StringBuilder(trimmed.length() * 2);
    for (char c : trimmed.toCharArray()) {
      sb.append(String.format("%02x", (int) c));
    }
    return sb.toString();
  }

  // ── Facet counts: conversations per filter value, for the counts on the filter chips. ──
  // Each returns (value, conversation count) rows. Array facets count DISTINCT ids so a
  // conversation listing the same risk twice is counted once.

  @Query(
      value =
          "SELECT protocol, count(*) FROM conversations WHERE file_id = :fileId"
              + " AND protocol IS NOT NULL GROUP BY protocol",
      nativeQuery = true)
  List<Object[]> countByProtocol(@Param("fileId") UUID fileId);

  @Query(
      value =
          "SELECT upper(tshark_protocol), count(*) FROM conversations WHERE file_id = :fileId"
              + " AND tshark_protocol IS NOT NULL AND tshark_protocol <> ''"
              + " GROUP BY upper(tshark_protocol)",
      nativeQuery = true)
  List<Object[]> countByL7ProtocolUpper(@Param("fileId") UUID fileId);

  @Query(
      value =
          "SELECT app_name, count(*) FROM conversations WHERE file_id = :fileId"
              + " AND app_name IS NOT NULL AND app_name <> '' GROUP BY app_name",
      nativeQuery = true)
  List<Object[]> countByAppName(@Param("fileId") UUID fileId);

  @Query(
      value =
          "SELECT category, count(*) FROM conversations WHERE file_id = :fileId"
              + " AND category IS NOT NULL AND category <> '' GROUP BY category",
      nativeQuery = true)
  List<Object[]> countByCategory(@Param("fileId") UUID fileId);

  /** Conversations per connection outcome (#1233); those without one are counted as UNKNOWN. */
  @Query(
      value =
          "SELECT coalesce(connection_outcome, 'UNKNOWN'), count(*) FROM conversations"
              + " WHERE file_id = :fileId GROUP BY 1",
      nativeQuery = true)
  List<Object[]> countByConnectionOutcome(@Param("fileId") UUID fileId);

  @Query(
      value =
          "SELECT r, count(DISTINCT c.id) FROM conversations c, unnest(c.flow_risks) r"
              + " WHERE c.file_id = :fileId GROUP BY r",
      nativeQuery = true)
  List<Object[]> countByRiskType(@Param("fileId") UUID fileId);

  @Query(
      value =
          "SELECT r, count(DISTINCT c.id) FROM conversations c, unnest(c.custom_signatures) r"
              + " WHERE c.file_id = :fileId GROUP BY r",
      nativeQuery = true)
  List<Object[]> countByCustomSignature(@Param("fileId") UUID fileId);

  @Query(
      value =
          "SELECT r, count(DISTINCT c.id) FROM conversations c, unnest(c.suricata_alerts) r"
              + " WHERE c.file_id = :fileId GROUP BY r",
      nativeQuery = true)
  List<Object[]> countBySuricataAlert(@Param("fileId") UUID fileId);

  /** Same semantics as the country filter: either end resolves to the country. */
  @Query(
      value =
          "SELECT g.country_code, count(DISTINCT c.id) FROM conversations c"
              + " JOIN ip_geo_cache g ON g.ip = c.src_ip OR g.ip = c.dst_ip"
              + " WHERE c.file_id = :fileId AND g.country_code IS NOT NULL"
              + " GROUP BY g.country_code",
      nativeQuery = true)
  List<Object[]> countByCountry(@Param("fileId") UUID fileId);

  /** Same semantics as the device-type filter: either end is classified as the type. */
  @Query(
      value =
          "SELECT h.device_type, count(DISTINCT c.id) FROM conversations c"
              + " JOIN host_classifications h ON h.file_id = c.file_id"
              + " AND (h.ip = c.src_ip OR h.ip = c.dst_ip)"
              + " WHERE c.file_id = :fileId GROUP BY h.device_type",
      nativeQuery = true)
  List<Object[]> countByDeviceType(@Param("fileId") UUID fileId);

  @Query(
      value =
          "SELECT detected_file_type, count(DISTINCT conversation_id) FROM packets"
              + " WHERE file_id = :fileId AND detected_file_type IS NOT NULL"
              + " AND conversation_id IS NOT NULL GROUP BY detected_file_type",
      nativeQuery = true)
  List<Object[]> countByFileType(@Param("fileId") UUID fileId);

  /** nDPI app name, captures it's in, conversations; original captures only (#protocol reference). */
  @Query(
      value =
          "SELECT c.app_name, count(DISTINCT c.file_id), count(*) FROM conversations c"
              + " JOIN files f ON f.id = c.file_id"
              + " WHERE c.app_name IS NOT NULL AND btrim(c.app_name) <> '' AND f.is_version = false"
              + " GROUP BY c.app_name",
      nativeQuery = true)
  List<Object[]> appUsage();

  /** The original captures an nDPI app name appears in: id, name, conversations; most first. */
  @Query(
      value =
          "SELECT f.id, f.file_name, count(*) FROM conversations c JOIN files f ON f.id = c.file_id"
              + " WHERE c.app_name = :app AND f.is_version = false"
              + " GROUP BY f.id, f.file_name ORDER BY count(*) DESC, f.file_name LIMIT :lim",
      nativeQuery = true)
  List<Object[]> appCaptures(@Param("app") String app, @Param("lim") int limit);

  /** TCP conversations in a capture (#1268). */
  @Query(
      value = "SELECT count(*) FROM conversations WHERE file_id = :fileId AND transport = 'TCP'",
      nativeQuery = true)
  long countTcp(@Param("fileId") UUID fileId);

  /** TCP conversations whose handshake isn't in the capture: no connection outcome (#1233, #1268). */
  @Query(
      value =
          "SELECT count(*) FROM conversations WHERE file_id = :fileId AND transport = 'TCP'"
              + " AND connection_outcome IS NULL",
      nativeQuery = true)
  long countTcpWithoutHandshake(@Param("fileId") UUID fileId);
}
