package com.tracepcap.analysis.service;

import static com.tracepcap.common.db.PagedSql.search;

import com.tracepcap.analysis.entity.CapturedCredentialEntity;
import com.tracepcap.analysis.repository.CapturedCredentialRepository;
import com.tracepcap.analysis.spi.CredentialLookup;
import com.tracepcap.common.db.CaptureSpread;
import com.tracepcap.common.db.PagedSql;
import com.tracepcap.common.dto.PagedResponse;
import com.tracepcap.common.time.ServerTime;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Persists and reads the capture's cleartext credentials (#1528). The write is REQUIRES_NEW so a
 * failure rolls back only this write, and the caller catches it.
 */
@Service
@RequiredArgsConstructor
public class CredentialStore implements CredentialLookup {

  private final CapturedCredentialRepository repository;
  private final JdbcTemplate jdbc;

  static final String KIND_PASSWORD = "password";
  static final String KIND_HASH = "hash";

  /** Regenerates this file's cleartext logins and hashes (for a full re-analysis). */
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public void replaceForFile(UUID fileId, List<CredentialResolverService.Credential> credentials,
      List<HashResolverService.Hash> hashes) {
    replaceCleartext(fileId, credentials);
    replaceHashes(fileId, hashes);
  }

  /**
   * Regenerates this file's cleartext logins, leaving any hashes alone. Its own kind, so a failed
   * hash pass can't wipe the logins and the other way round (#1528).
   */
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public void replaceCleartext(UUID fileId, List<CredentialResolverService.Credential> credentials) {
    repository.deleteByFileIdAndSecretKind(fileId, KIND_PASSWORD);
    if (credentials.isEmpty()) return;
    repository.saveAll(credentials.stream()
        .map(c -> CapturedCredentialEntity.builder()
            .fileId(fileId).protocol(c.protocol()).mechanism(c.mechanism()).secretKind(KIND_PASSWORD)
            .clientIp(cut(c.clientIp(), 45)).clientPort(c.clientPort())
            .serverIp(cut(c.serverIp(), 45)).serverPort(c.serverPort())
            .target(cut(clean(c.target()), 255)).username(cut(clean(c.username()), 255)).secret(clean(c.secret()))
            .outcome(c.outcome()).anonymous(c.anonymous()).firstFrame(c.firstFrame())
            .firstSeen(c.firstSeen() == null ? null : ServerTime.of(c.firstSeen())).seen(c.count())
            .build())
        .toList());
  }

  /** Regenerates this file's hashes, leaving any cleartext logins alone. */
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public void replaceHashes(UUID fileId, List<HashResolverService.Hash> hashes) {
    repository.deleteByFileIdAndSecretKind(fileId, KIND_HASH);
    if (hashes.isEmpty()) return;
    repository.saveAll(hashes.stream()
        // The hash type goes in `mechanism`, so one column shows "Basic" / "USER/PASS" / "NetNTLMv2".
        .map(h -> CapturedCredentialEntity.builder()
            .fileId(fileId).protocol(h.protocol()).mechanism(h.hashType()).secretKind(KIND_HASH)
            .hashType(h.hashType()).hashcatMode(h.hashcatMode()).salted(h.salted())
            .clientIp(cut(h.clientIp(), 45)).clientPort(h.clientPort())
            .serverIp(cut(h.serverIp(), 45)).serverPort(h.serverPort())
            .username(cut(clean(h.username()), 255)).secret(clean(h.hashcat()))
            .outcome(CredentialResolverService.UNKNOWN).anonymous(false).firstFrame(h.firstFrame())
            .firstSeen(h.firstSeen() == null ? null : ServerTime.of(h.firstSeen())).seen(h.count())
            .build())
        .toList());
  }

  @Override
  @Transactional(readOnly = true)
  public PagedResponse<Credential> credentials(UUID fileId, String query, int page, int pageSize) {
    String q = search(query);
    // The secret column is never selected here.
    return PagedSql.page(jdbc,
        "SELECT id, protocol, mechanism, client_ip, client_port, server_ip, server_port, target, username, outcome,"
            + " anonymous, first_frame, first_seen, seen, secret_kind, hash_type, hashcat_mode, salted,"
            + " count(*) OVER () AS total FROM captured_credentials"
            + " WHERE file_id = ? AND (? = '' OR position(? in lower(username || ' ' || protocol || ' ' || client_ip"
            + " || ' ' || server_ip || ' ' || COALESCE(target, ''))) > 0)"
            + " ORDER BY (outcome = 'ACCEPTED') DESC, (secret_kind = 'password') DESC, anonymous, seen DESC, id",
        CredentialStore::listed,
        page, pageSize, fileId, q, q);
  }

  @Override
  @Transactional(readOnly = true)
  public PagedResponse<Credential> mostSevere(UUID fileId, int limit) {
    // The secret column is never selected here either.
    return PagedSql.page(jdbc,
        "SELECT id, protocol, mechanism, client_ip, client_port, server_ip, server_port, target, username, outcome,"
            + " anonymous, first_frame, first_seen, seen, secret_kind, hash_type, hashcat_mode, salted,"
            + " count(*) OVER () AS total FROM captured_credentials WHERE file_id = ?"
            + " ORDER BY (outcome = 'ACCEPTED' OR secret_kind = 'hash') DESC, anonymous, seen DESC, id",
        CredentialStore::listed, 1, limit, fileId);
  }

  /** One listed row, its secret masked (the column isn't even selected). */
  private static Credential listed(java.sql.ResultSet rs, int i) throws java.sql.SQLException {
    LocalDateTime first = rs.getObject("first_seen", LocalDateTime.class);
    Integer mode = rs.getObject("hashcat_mode") == null ? null : rs.getInt("hashcat_mode");
    return new Credential(rs.getLong("id"), rs.getString("protocol"), rs.getString("mechanism"),
        rs.getString("client_ip"), rs.getInt("client_port"), rs.getString("server_ip"), rs.getInt("server_port"),
        rs.getString("target"), rs.getString("username"), MASK, rs.getString("outcome"),
        rs.getBoolean("anonymous"), rs.getLong("first_frame"),
        first == null ? null : ServerTime.toInstant(first), rs.getInt("seen"),
        rs.getString("secret_kind"), rs.getString("hash_type"), mode, rs.getBoolean("salted"));
  }

  @Override
  @Transactional(readOnly = true)
  public Optional<Revealed> secret(UUID fileId, long credentialId) {
    return repository.findByIdAndFileId(credentialId, fileId)
        .map(e -> new Revealed(e.getProtocol(), e.getUsername(), e.getServerIp(), e.getServerPort(), e.getSecret()));
  }

  @Override
  @Transactional(readOnly = true)
  public long count(UUID fileId) {
    return repository.countByFileId(fileId);
  }

  /**
   * Text Postgres will store: a NUL byte, which a base64-decoded secret can hold, makes it refuse
   * the whole batch. Shown as the escape a reader would recognise.
   */
  static String clean(String s) {
    return s == null ? null : s.replace("\0", "\\0");
  }

  private static String cut(String s, int max) {
    return s == null || s.length() <= max ? s : s.substring(0, max);
  }

  /** The columns a login merges on (#1536). */
  private static final String LOGIN = "protocol, server_ip, server_port, username, secret_kind";

  @Override
  @Transactional(readOnly = true)
  public PagedResponse<NetworkCredential> credentialsAcross(
      List<UUID> fileIds, String query, boolean newInLatest, int page, int pageSize) {
    if (fileIds.isEmpty()) return PagedResponse.of(List.of(), 0, page, pageSize);
    String q = search(query);
    return PagedSql.page(jdbc,
        "WITH " + CaptureSpread.SNAPSHOTS
            + " SELECT " + LOGIN + ", (array_agg(DISTINCT mechanism))[1:3] AS mechanisms,"
            + " max(hash_type) AS hash_type, max(hashcat_mode) AS hashcat_mode,"
            + " CASE WHEN bool_or(outcome = 'ACCEPTED') THEN 'ACCEPTED' WHEN bool_or(outcome = 'REFUSED') THEN 'REFUSED'"
            + " ELSE 'UNKNOWN' END AS best, bool_or(anonymous) AS anon, count(DISTINCT secret) AS secrets,"
            + " sum(seen) AS sent, (array_agg(DISTINCT client_ip))[1:5] AS clients, count(DISTINCT client_ip) AS client_count,"
            + " min(first_seen) AS first_seen," + CaptureSpread.COLUMNS + " count(*) OVER () AS total"
            + " FROM captured_credentials JOIN s ON s.file_id = captured_credentials.file_id"
            // Never the secret: the search can't be used to test guesses.
            + " WHERE (? = '' OR position(? in lower(username || ' ' || protocol || ' ' || server_ip || ' '"
            + " || client_ip || ' ' || COALESCE(target, ''))) > 0)"
            + " GROUP BY " + LOGIN + CaptureSpread.NEW_ONLY
            + " ORDER BY bool_or(outcome = 'ACCEPTED') DESC, (secret_kind = 'password') DESC, first_ord DESC,"
            + " sent DESC, " + LOGIN,
        (rs, i) -> {
          LocalDateTime first = rs.getObject("first_seen", LocalDateTime.class);
          return new NetworkCredential(
              new CredentialGroup(rs.getString("protocol"), PagedSql.strings(rs.getArray("mechanisms")),
                  rs.getString("server_ip"), rs.getInt("server_port"), rs.getString("username"),
                  rs.getString("secret_kind"), rs.getString("hash_type"),
                  rs.getObject("hashcat_mode") == null ? null : rs.getInt("hashcat_mode"), rs.getString("best"),
                  rs.getBoolean("anon"), rs.getLong("secrets"), rs.getLong("sent"),
                  PagedSql.strings(rs.getArray("clients")), rs.getLong("client_count"),
                  first == null ? null : ServerTime.toInstant(first)),
              CaptureSpread.of(rs));
        },
        page, pageSize, CaptureSpread.uuidArray(fileIds), q, q, newInLatest, CaptureSpread.latest(fileIds));
  }

  @Override
  @Transactional(readOnly = true)
  public NetworkCounts countsAcross(List<UUID> fileIds) {
    if (fileIds.isEmpty()) return new NetworkCounts(0, 0);
    return jdbc.queryForObject(
        "WITH " + CaptureSpread.SNAPSHOTS + " SELECT count(*), count(*) FILTER (WHERE f = ?) FROM"
            + " (SELECT min(s.ord) AS f FROM captured_credentials JOIN s ON s.file_id = captured_credentials.file_id"
            + " GROUP BY " + LOGIN + ") x",
        (rs, i) -> new NetworkCounts(rs.getLong(1), rs.getLong(2)),
        CaptureSpread.uuidArray(fileIds), CaptureSpread.latest(fileIds));
  }

  @Override
  @Transactional(readOnly = true)
  public List<Occurrence> occurrences(List<UUID> fileIds, LoginKey login) {
    if (fileIds.isEmpty()) return List.of();
    return jdbc.query(
        "WITH " + CaptureSpread.SNAPSHOTS + " SELECT c.file_id, c.id, c.outcome, c.seen, c.first_seen"
            + " FROM captured_credentials c JOIN s ON s.file_id = c.file_id"
            + " WHERE c.protocol = ? AND c.server_ip = ? AND c.server_port = ? AND c.username = ? AND c.secret_kind = ?"
            + " ORDER BY s.ord, c.id",
        (rs, i) -> {
          LocalDateTime first = rs.getObject("first_seen", LocalDateTime.class);
          return new Occurrence(rs.getObject("file_id", UUID.class), rs.getLong("id"), rs.getString("outcome"),
              rs.getInt("seen"), first == null ? null : ServerTime.toInstant(first));
        },
        CaptureSpread.uuidArray(fileIds), login.protocol(), login.serverIp(), login.serverPort(), login.username(),
        login.secretKind());
  }
}
