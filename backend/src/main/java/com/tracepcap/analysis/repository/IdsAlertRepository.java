package com.tracepcap.analysis.repository;

import com.tracepcap.analysis.entity.IdsAlertEntity;
import java.util.List;
import java.util.UUID;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface IdsAlertRepository extends JpaRepository<IdsAlertEntity, UUID> {

  List<IdsAlertEntity> findByConversationIdOrderByAlertTimeAsc(UUID conversationId);

  List<IdsAlertEntity> findByFileIdOrderByAlertTimeAsc(UUID fileId);

  /** A capture's alerts counted per rule (#1477): sid, signature, logged class, count. */
  @Query("SELECT a.sid, a.signature, a.category, COUNT(a) FROM IdsAlertEntity a"
      + " WHERE a.fileId = :fileId GROUP BY a.sid, a.signature, a.category")
  List<Object[]> countBySignature(@Param("fileId") UUID fileId);

  /**
   * A capture's alerts counted per rule and host pair, with when each pair first and last fired
   * (#1478): sid, signature, class, src, dst, first, last, count. At most {@code perRule} pairs per
   * rule, its busiest, so a scan rule with thousands of pairs can't crowd out a victim's few alerts;
   * then at most {@code total}, busiest first.
   */
  @Query(value = "SELECT sid, signature, category, src_ip, dst_ip, first_at, last_at, n FROM ("
      + " SELECT sid, signature, category, src_ip, dst_ip, MIN(alert_time) AS first_at,"
      + " MAX(alert_time) AS last_at, COUNT(*) AS n,"
      + " ROW_NUMBER() OVER (PARTITION BY sid ORDER BY COUNT(*) DESC) AS rk"
      + " FROM ids_alerts WHERE file_id = :fileId"
      + " GROUP BY sid, signature, category, src_ip, dst_ip) g"
      + " WHERE rk <= :perRule ORDER BY n DESC LIMIT :total", nativeQuery = true)
  List<Object[]> countByPair(
      @Param("fileId") UUID fileId, @Param("perRule") int perRule, @Param("total") int total);

  /** The distinct endpoints of the alerts that involve any of these addresses. */
  @Query("SELECT DISTINCT a.srcIp, a.srcPort, a.dstIp, a.dstPort FROM IdsAlertEntity a"
      + " WHERE a.fileId = :fileId AND (a.srcIp IN :ips OR a.dstIp IN :ips)")
  List<Object[]> endpointsInvolving(
      @Param("fileId") UUID fileId, @Param("ips") java.util.Collection<String> ips);

  @Modifying
  @Query("DELETE FROM IdsAlertEntity a WHERE a.fileId = :fileId")
  void deleteByFileId(@Param("fileId") UUID fileId);
}
