package com.tracepcap.monitor.service;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;

/**
 * How much each address sent and received in a capture, and in how many conversations (#429), from
 * the conversations' directional byte counts. A capture analysed before those were counted (#1260)
 * splits each conversation's total evenly: the totals stay right, the direction is a guess.
 */
@Component
@RequiredArgsConstructor
public class HostVolumes {

  /** One address's traffic in one capture. */
  public record Volume(long sent, long received, long flows) {
    public long total() {
      return sent + received;
    }
  }

  private static final String SQL =
      "SELECT ip, SUM(sent) AS sent, SUM(received) AS received, COUNT(*) AS flows FROM ("
          + " SELECT src_ip AS ip, COALESCE(bytes_src_to_dst, total_bytes / 2) AS sent,"
          + "   COALESCE(bytes_dst_to_src, total_bytes - total_bytes / 2) AS received"
          + " FROM conversations WHERE file_id = ?"
          + " UNION ALL"
          + " SELECT dst_ip, COALESCE(bytes_dst_to_src, total_bytes - total_bytes / 2),"
          + "   COALESCE(bytes_src_to_dst, total_bytes / 2)"
          + " FROM conversations WHERE file_id = ?"
          + ") v WHERE ip IS NOT NULL GROUP BY ip";

  private final JdbcTemplate jdbc;

  public Map<String, Volume> of(UUID fileId) {
    Map<String, Volume> out = new LinkedHashMap<>();
    if (fileId == null) return out;
    jdbc.query(SQL, rs -> {
      out.put(rs.getString("ip"), new Volume(rs.getLong("sent"), rs.getLong("received"), rs.getLong("flows")));
    }, fileId, fileId);
    return out;
  }
}
