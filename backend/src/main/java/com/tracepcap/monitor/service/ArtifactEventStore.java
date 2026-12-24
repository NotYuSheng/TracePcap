package com.tracepcap.monitor.service;

import com.tracepcap.analysis.spi.ConversationArtifactLookup;
import com.tracepcap.analysis.spi.CredentialLookup;
import com.tracepcap.common.dto.PagedResponse;
import com.tracepcap.common.net.Endpoints;
import com.tracepcap.common.time.ServerTime;
import com.tracepcap.extraction.service.ExtractedFileArtifacts;
import com.tracepcap.hostlog.service.HostLogArtifacts;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity.ChangeType;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity.EntityType;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity.Severity;
import com.tracepcap.monitor.entity.NetworkSnapshotEntity;
import com.tracepcap.monitor.repository.NetworkChangeEventRepository;
import com.tracepcap.monitor.repository.NetworkSnapshotRepository;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.function.BiFunction;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * The {@code ARTIFACT_NEW} / {@code ARTIFACTS_NEW} events of a monitored network (#1536): for each
 * snapshot after the first, what it revealed that no earlier snapshot did. Those worth a look on
 * their own ({@link ArtifactEventRules}) are an event each; the rest are counted in one INFO event
 * per kind, with a few examples.
 *
 * <p>Reconciled whole after any change to the snapshots (added, removed, reordered), like the
 * ATT&amp;CK events: an event that still holds is kept, with its review, one that no longer does is
 * removed, and a new one is added. Runs under the network's row lock, after the change committed.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class ArtifactEventStore {

  /** How many new artifacts of one kind are looked at for per-item events, per snapshot. */
  static final int SCAN_CAP = 2000;

  private static final int PAGE = 200;
  private static final int EXAMPLES = 5;

  private final JdbcTemplate jdbc;
  private final NetworkSnapshotRepository snapshots;
  private final NetworkChangeEventRepository events;
  private final ConversationArtifactLookup conversations;
  private final HostLogArtifacts hostLogs;
  private final ExtractedFileArtifacts files;
  private final CredentialLookup credentials;

  /** An event the snapshot should have: its type, key, severity and what it says. */
  record Wanted(ChangeType type, String key, Severity severity, Map<String, Object> value) {}

  @Transactional
  public void reconcile(UUID networkId) {
    if (jdbc.queryForList("SELECT id FROM networks WHERE id = ? FOR UPDATE", networkId).isEmpty()) return;
    List<NetworkSnapshotEntity> ordered = snapshots.findByNetworkIdWithFileOrderBySnapshotOrderAsc(networkId);
    List<UUID> fileIds = ordered.stream().map(s -> s.getFile().getId()).toList();
    for (int i = 0; i < ordered.size(); i++) {
      // The first snapshot has nothing before it: everything in it would be "new".
      Map<String, Wanted> wanted =
          i == 0 ? Map.of() : wantedFor(fileIds.subList(0, i + 1), ordered.get(i).getFile().getEndTime());
      apply(ordered.get(i), i == 0 ? null : ordered.get(i - 1), wanted);
    }
  }

  /** What the last capture of {@code chain} revealed that none before it did. */
  Map<String, Wanted> wantedFor(List<UUID> chain, LocalDateTime captureEnd) {
    Map<String, Wanted> out = new LinkedHashMap<>();
    Instant end = captureEnd == null ? null : ServerTime.toInstant(captureEnd);

    // Files: malicious ones come first in the listing, so the scan can stop at the first clean one.
    Rollup files = new Rollup("files", "file", "files");
    scan((p, n) -> this.files.filesAcross(chain, null, true, p, n), files, f -> {
      var x = f.file();
      String name = x.names().isEmpty() ? x.sha256() : x.names().get(0);
      if (!x.malicious()) return files.add(name);
      Map<String, Object> v = value("file", name, "malicious");
      v.put("sha256", x.sha256());
      if (x.scanDetail() != null) v.put("detail", x.scanDetail());
      if (x.sourceUrl() != null) v.put("url", x.sourceUrl());
      return item(out, "file", x.sha256(), Severity.CRITICAL, v);
    });
    files.into(out);

    Rollup logins = new Rollup("credentials", "login", "logins");
    scan((p, n) -> credentials.credentialsAcross(chain, null, true, p, n), logins, c -> {
      var x = c.credential();
      String server = Endpoints.of(x.serverIp(), x.serverPort());
      String label = x.protocol() + " " + x.username() + " on " + server;
      Severity sev = ArtifactEventRules.login(x.secretKind(), x.outcome(), x.anonymous());
      if (sev == null) return logins.add(label);
      Map<String, Object> v = value("credential", label,
          "hash".equals(x.secretKind()) ? "hash" : "ACCEPTED".equals(x.outcome()) ? "accepted" : "refused");
      v.put("protocol", x.protocol());
      v.put("username", x.username());
      v.put("server", server);
      if (x.hashType() != null) v.put("hashType", x.hashType());
      return item(out, "credential",
          x.protocol() + "|" + x.serverIp() + "|" + x.serverPort() + "|" + x.username() + "|" + x.secretKind(), sev, v);
    });
    logins.into(out);

    Rollup names = new Rollup("dns-names", "DNS name", "DNS names");
    scan((p, n) -> hostLogs.dnsNamesAcross(chain, null, true, p, n), names, d -> {
      var x = d.dnsName();
      if (x.answered()) return names.add(x.name());
      Map<String, Object> v = value("dns-name", x.name(), "unanswered");
      if (!x.responseCodes().isEmpty()) v.put("responseCodes", x.responseCodes());
      return item(out, "dns-name", x.name(), Severity.WARNING, v);
    });
    names.into(out);

    // Certificates: changed on a known server, self-signed, or expired when the capture ended.
    Map<String, String> changedOn = new LinkedHashMap<>();
    Map<String, String> previous = new LinkedHashMap<>();
    for (var c : conversations.certificateChangesInLatest(chain)) {
      String k = certKey(c.subject(), c.issuer(), c.notBefore(), c.notAfter());
      changedOn.putIfAbsent(k, c.server());
      previous.putIfAbsent(k, c.previousSubject());
    }
    Rollup certs = new Rollup("certificates", "certificate", "certificates");
    scan((p, n) -> conversations.certificatesAcross(chain, null, true, p, n), certs, c -> {
      var x = c.certificate();
      String k = certKey(x.subject(), x.issuer(), x.notBefore(), x.notAfter());
      String label = x.subject() == null ? String.valueOf(x.issuer()) : x.subject();
      boolean expired = end != null && x.notAfter() != null && x.notAfter().isBefore(end);
      String reason = changedOn.containsKey(k) ? "changed" : x.selfSigned() ? "self-signed" : expired ? "expired" : null;
      if (reason == null) return certs.add(label);
      Map<String, Object> v = value("certificate", label, reason);
      if (x.issuer() != null) v.put("issuer", x.issuer());
      if (changedOn.containsKey(k)) {
        v.put("server", changedOn.get(k));
        if (previous.get(k) != null) v.put("previousSubject", previous.get(k));
      }
      if (x.selfSigned()) v.put("selfSigned", true);
      if (expired) v.put("expired", true);
      return item(out, "certificate", k, Severity.WARNING, v);
    });
    certs.into(out);

    Rollup agents = new Rollup("user-agents", "user agent", "user agents");
    scan((p, n) -> conversations.userAgentsAcross(chain, null, true, p, n), agents, a -> {
      String ua = a.userAgent().userAgent();
      if (!ArtifactEventRules.scriptAgent(ua)) return agents.add(ua);
      Map<String, Object> v = value("user-agent", ua, "script");
      v.put("clients", a.userAgent().clients());
      return item(out, "user-agent", ua, Severity.WARNING, v);
    });
    agents.into(out);

    Rollup paths = new Rollup("web-requests", "web path", "web paths");
    scan((p, n) -> hostLogs.webRequestsAcross(chain, null, true, p, n), paths, w -> {
      var x = w.webRequest();
      String label = x.method() + " " + x.path() + " on " + x.server();
      if (!ArtifactEventRules.erroring(x.requests(), x.ok(), x.clientErrors(), x.serverErrors())) return paths.add(label);
      Map<String, Object> v = value("web-request", label, "erroring");
      v.put("requests", x.requests());
      v.put("errors", x.clientErrors() + x.serverErrors());
      return item(out, "web-request", x.server() + "|" + x.method() + "|" + x.path(), Severity.WARNING, v);
    });
    paths.into(out);

    // Websites: only counted, there's no per-item rule; the first page carries the total.
    Rollup sites = new Rollup("websites", "website", "websites");
    var page = conversations.websitesAcross(chain, null, true, 1, EXAMPLES);
    page.getData().forEach(w -> sites.add(w.website().name()));
    sites.count = page.getTotal();
    sites.into(out);
    return out;
  }

  /**
   * Walks the new artifacts of one kind, a page at a time, up to {@link #SCAN_CAP}. {@code each}
   * returns true for one raised as an event of its own, false for one only counted.
   */
  private <T> void scan(BiFunction<Integer, Integer, PagedResponse<T>> page, Rollup rollup,
      java.util.function.Predicate<T> each) {
    int seen = 0;
    for (int p = 1; seen < SCAN_CAP; p++) {
      PagedResponse<T> r = page.apply(p, PAGE);
      if (p == 1) rollup.total = r.getTotal();
      for (T t : r.getData()) {
        if (each.test(t)) rollup.flagged++; // raised on its own, so not counted again
        seen++;
      }
      if (r.getData().size() < PAGE) break;
    }
    if (rollup.total > SCAN_CAP) {
      log.info("Artifact events: {} new {}; the first {} were checked for events of their own",
          rollup.total, rollup.plural, SCAN_CAP);
    }
  }

  /** The new artifacts of one kind not raised on their own: counted, with a few examples. */
  private static final class Rollup {
    final String kind;
    final String singular;
    final String plural;
    long total;
    long flagged;
    long count = -1;
    final List<String> examples = new ArrayList<>();

    Rollup(String kind, String singular, String plural) {
      this.kind = kind;
      this.singular = singular;
      this.plural = plural;
    }

    /** Counted, not raised on its own: false, for {@link #scan}. */
    boolean add(String label) {
      if (examples.size() < EXAMPLES && label != null) examples.add(label.length() > 200 ? label.substring(0, 200) : label);
      return false;
    }

    void into(Map<String, Wanted> out) {
      long n = count >= 0 ? count : total - flagged;
      if (n <= 0) return;
      Map<String, Object> v = new LinkedHashMap<>();
      v.put("kind", kind);
      v.put("count", n);
      v.put("noun", n == 1 ? singular : plural);
      v.put("examples", List.copyOf(examples));
      out.put(ChangeType.ARTIFACTS_NEW + "|" + kind, new Wanted(ChangeType.ARTIFACTS_NEW, kind, Severity.INFO, v));
    }
  }

  private boolean item(Map<String, Wanted> out, String kind, String identity, Severity severity, Map<String, Object> v) {
    String key = key(kind, identity);
    out.put(ChangeType.ARTIFACT_NEW + "|" + key, new Wanted(ChangeType.ARTIFACT_NEW, key, severity, v));
    return true;
  }

  private static Map<String, Object> value(String kind, String label, String reason) {
    Map<String, Object> v = new LinkedHashMap<>();
    v.put("kind", kind);
    v.put("label", label == null ? "" : label.length() > 500 ? label.substring(0, 500) : label);
    v.put("reason", reason);
    return v;
  }

  /** The event key: kind and identity, or the identity's hash when it won't fit (255). */
  static String key(String kind, String identity) {
    String k = kind + ":" + identity;
    return k.length() <= 255 ? k : kind + ":sha256:" + sha256(identity);
  }

  private static String certKey(String subject, String issuer, Instant notBefore, Instant notAfter) {
    return subject + "|" + issuer + "|" + notBefore + "|" + notAfter;
  }

  private static String sha256(String s) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  /** Brings one snapshot's artifact events to {@code wanted}, keeping those that still hold. */
  private void apply(NetworkSnapshotEntity s, NetworkSnapshotEntity previous, Map<String, Wanted> wanted) {
    List<NetworkChangeEventEntity> have = events.findByToSnapshotId(s.getId()).stream()
        .filter(e -> e.getChangeType() == ChangeType.ARTIFACT_NEW || e.getChangeType() == ChangeType.ARTIFACTS_NEW)
        .toList();
    Map<String, Wanted> left = new LinkedHashMap<>(wanted);
    List<NetworkChangeEventEntity> gone = new ArrayList<>();
    List<NetworkChangeEventEntity> changed = new ArrayList<>();
    for (NetworkChangeEventEntity e : have) {
      Wanted w = left.remove(e.getChangeType() + "|" + e.getEntityKey());
      if (w == null) {
        gone.add(e);
        continue;
      }
      // Still holds: keep it and its review, bringing its details and previous snapshot up to date.
      UUID from = e.getFromSnapshot() == null ? null : e.getFromSnapshot().getId();
      boolean moved = previous != null && !Objects.equals(from, previous.getId());
      if (moved || e.getSeverity() != w.severity() || !Objects.equals(e.getNewValue(), w.value())) {
        if (moved) e.setFromSnapshot(previous);
        e.setSeverity(w.severity());
        e.setNewValue(w.value());
        changed.add(e);
      }
    }
    if (!gone.isEmpty()) events.deleteAll(gone);
    if (!changed.isEmpty()) events.saveAll(changed);
    List<NetworkChangeEventEntity> added = new ArrayList<>();
    for (Wanted w : left.values()) {
      added.add(NetworkChangeEventEntity.builder()
          .network(s.getNetwork())
          .fromSnapshot(previous)
          .toSnapshot(s)
          .changeType(w.type())
          .entityType(EntityType.ARTIFACT)
          .entityKey(w.key())
          .newValue(w.value())
          .severity(w.severity())
          .detectedAt(LocalDateTime.now())
          .build());
    }
    if (!added.isEmpty()) events.saveAll(added);
  }
}
