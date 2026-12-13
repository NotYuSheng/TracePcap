package com.tracepcap.analysis.service;

import static com.tracepcap.common.db.PagedSql.search;

import com.tracepcap.analysis.entity.CapturedCredentialEntity;
import com.tracepcap.analysis.repository.CapturedCredentialRepository;
import com.tracepcap.analysis.spi.CredentialLookup;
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

  /** Regenerates this file's credentials and hashes (re-analysis re-derives the same ones). */
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public void replaceForFile(UUID fileId, List<CredentialResolverService.Credential> credentials,
      List<HashResolverService.Hash> hashes) {
    repository.deleteByFileId(fileId);
    List<CapturedCredentialEntity> rows = new java.util.ArrayList<>();
    for (CredentialResolverService.Credential c : credentials) {
      rows.add(CapturedCredentialEntity.builder()
          .fileId(fileId).protocol(c.protocol()).mechanism(c.mechanism()).secretKind("password")
          .clientIp(cut(c.clientIp(), 45)).clientPort(c.clientPort())
          .serverIp(cut(c.serverIp(), 45)).serverPort(c.serverPort())
          .target(cut(clean(c.target()), 255)).username(cut(clean(c.username()), 255)).secret(clean(c.secret()))
          .outcome(c.outcome()).anonymous(c.anonymous()).firstFrame(c.firstFrame())
          .firstSeen(c.firstSeen() == null ? null : ServerTime.of(c.firstSeen())).seen(c.count())
          .build());
    }
    for (HashResolverService.Hash h : hashes) {
      // The hash type goes in `mechanism`, so one column shows "Basic" / "USER/PASS" / "NetNTLMv2".
      rows.add(CapturedCredentialEntity.builder()
          .fileId(fileId).protocol(h.protocol()).mechanism(h.hashType()).secretKind("hash")
          .hashType(h.hashType()).hashcatMode(h.hashcatMode()).salted(h.salted())
          .clientIp(cut(h.clientIp(), 45)).clientPort(h.clientPort())
          .serverIp(cut(h.serverIp(), 45)).serverPort(h.serverPort())
          .username(cut(clean(h.username()), 255)).secret(clean(h.hashcat()))
          .outcome(CredentialResolverService.UNKNOWN).anonymous(false).firstFrame(h.firstFrame())
          .firstSeen(h.firstSeen() == null ? null : ServerTime.of(h.firstSeen())).seen(h.count())
          .build());
    }
    if (!rows.isEmpty()) repository.saveAll(rows);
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
        (rs, i) -> {
          LocalDateTime first = rs.getObject("first_seen", LocalDateTime.class);
          Integer mode = rs.getObject("hashcat_mode") == null ? null : rs.getInt("hashcat_mode");
          return new Credential(rs.getLong("id"), rs.getString("protocol"), rs.getString("mechanism"),
              rs.getString("client_ip"), rs.getInt("client_port"), rs.getString("server_ip"), rs.getInt("server_port"),
              rs.getString("target"), rs.getString("username"), MASK, rs.getString("outcome"),
              rs.getBoolean("anonymous"), rs.getLong("first_frame"),
              first == null ? null : ServerTime.toInstant(first), rs.getInt("seen"),
              rs.getString("secret_kind"), rs.getString("hash_type"), mode, rs.getBoolean("salted"));
        },
        page, pageSize, fileId, q, q);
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
}
