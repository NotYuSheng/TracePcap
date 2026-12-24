package com.tracepcap.extraction.service;

import static com.tracepcap.common.db.PagedSql.search;
import static com.tracepcap.common.db.PagedSql.strings;

import com.tracepcap.common.db.CaptureSpread;
import com.tracepcap.common.db.PagedSql;
import com.tracepcap.common.dto.PagedResponse;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * The files a monitored network's captures carried (#1536), one row per file contents (SHA-256),
 * across its snapshots: the same file downloaded again is one row seen in several captures, and a
 * hash new in the latest capture stands out. Files recorded but not stored (too large) have no hash
 * and aren't listed.
 */
@Service
@RequiredArgsConstructor
public class ExtractedFileArtifacts {

  /**
   * One file's contents across the captures (malicious ones first, then newest).
   *
   * @param names up to 3 of the names it went by, latest first; {@code nameCount} how many in all
   * @param malicious whether a scan flagged it in any capture; {@code scanDetail} what said so
   * @param sourceUrl one URL it was downloaded from, when it came over HTTP
   */
  public record FileSummary(
      String sha256, List<String> names, long nameCount, String mimeType, Long size, long copies,
      boolean malicious, String scanDetail, String sourceUrl) {}

  /** A file and where it was seen across the captures. */
  public record NetworkFile(FileSummary file, CaptureSpread spread) {}

  private final JdbcTemplate jdbc;

  @Transactional(readOnly = true)
  public PagedResponse<NetworkFile> filesAcross(
      List<UUID> fileIds, String query, boolean newInLatest, int page, int pageSize) {
    if (fileIds.isEmpty()) return PagedResponse.of(List.of(), 0, page, pageSize);
    String q = search(query);
    return PagedSql.page(jdbc,
        "WITH " + CaptureSpread.SNAPSHOTS
            + " SELECT lower(sha256) AS sha, (array_agg(DISTINCT filename))[1:3] AS names,"
            + " count(DISTINCT filename) AS name_count, max(mime_type) AS mime, max(file_size) AS size,"
            + " count(*) AS copies, bool_or(scan_verdict IS NOT DISTINCT FROM 'malicious') AS malicious,"
            + " (array_agg(scan_detail) FILTER (WHERE scan_verdict IS NOT DISTINCT FROM 'malicious'))[1] AS detail,"
            + " (array_agg(source_url) FILTER (WHERE source_url IS NOT NULL))[1] AS url,"
            + CaptureSpread.COLUMNS + " count(*) OVER () AS total"
            + " FROM extracted_files JOIN s ON s.file_id = extracted_files.file_id"
            + " WHERE sha256 IS NOT NULL AND skipped_reason IS NULL"
            + " AND (? = '' OR position(? in lower(filename || ' ' || sha256 || ' ' || COALESCE(mime_type, ''))) > 0)"
            + " GROUP BY lower(sha256)" + CaptureSpread.NEW_ONLY
            + " ORDER BY bool_or(scan_verdict IS NOT DISTINCT FROM 'malicious') DESC, first_ord DESC, copies DESC, sha",
        (rs, i) -> new NetworkFile(
            new FileSummary(rs.getString("sha"), strings(rs.getArray("names")), rs.getLong("name_count"),
                rs.getString("mime"), rs.getObject("size") == null ? null : rs.getLong("size"), rs.getLong("copies"),
                rs.getBoolean("malicious"), rs.getString("detail"), rs.getString("url")),
            CaptureSpread.of(rs)),
        page, pageSize, CaptureSpread.uuidArray(fileIds), q, q, newInLatest, CaptureSpread.latest(fileIds));
  }

  /** How many distinct files across the captures, how many first in the last, how many malicious. */
  public record NetworkCounts(long files, long newFiles, long malicious) {}

  @Transactional(readOnly = true)
  public NetworkCounts countsAcross(List<UUID> fileIds) {
    if (fileIds.isEmpty()) return new NetworkCounts(0, 0, 0);
    return jdbc.queryForObject(
        "WITH " + CaptureSpread.SNAPSHOTS + " SELECT count(*), count(*) FILTER (WHERE f = ?), count(*) FILTER (WHERE m)"
            + " FROM (SELECT min(s.ord) AS f, bool_or(scan_verdict IS NOT DISTINCT FROM 'malicious') AS m FROM extracted_files"
            + " JOIN s ON s.file_id = extracted_files.file_id WHERE sha256 IS NOT NULL AND skipped_reason IS NULL"
            + " GROUP BY lower(sha256)) x",
        (rs, i) -> new NetworkCounts(rs.getLong(1), rs.getLong(2), rs.getLong(3)),
        CaptureSpread.uuidArray(fileIds), CaptureSpread.latest(fileIds));
  }
}
