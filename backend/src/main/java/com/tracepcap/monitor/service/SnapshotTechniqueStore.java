package com.tracepcap.monitor.service;

import com.tracepcap.common.attack.AttackMatrix;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity.ChangeType;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity.EntityType;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity.Severity;
import com.tracepcap.monitor.entity.NetworkSnapshotEntity;
import com.tracepcap.monitor.repository.NetworkChangeEventRepository;
import com.tracepcap.monitor.repository.NetworkSnapshotRepository;
import com.tracepcap.monitor.spi.CaptureTechniques;
import com.tracepcap.monitor.spi.CaptureTechniques.SeenTechnique;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Each snapshot's ATT&amp;CK techniques, and the {@code ATTACK_TECHNIQUE_NEW} events they make (#1482).
 *
 * <p>A technique is new to the network the first time any snapshot shows it, not just when the
 * previous one didn't. Each write runs in a transaction of its own under a row lock, after the
 * snapshot change has committed (see {@link SnapshotTechniqueJobs}), so it can neither roll back the
 * change nor collide with another recorder.
 *
 * <p>The recorded columns are written only here, by SQL, never through the snapshot entity, so a
 * snapshot save can't put them back.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SnapshotTechniqueStore {

  /** What is known of one snapshot's techniques. */
  public enum State { READ, FAILED, PENDING }

  /** One snapshot's techniques by id; empty unless {@code READ}. */
  public record Recorded(State state, Map<String, SeenTechnique> techniques) {}

  private final CaptureTechniques captureTechniques;
  private final JdbcTemplate jdbc;
  private final NetworkSnapshotRepository snapshots;
  private final NetworkChangeEventRepository events;

  /** A failed read is tried again after this long, not on every look. */
  static final int RETRY_FAILED_AFTER_MINUTES = 10;

  /** Not read yet, or failed long enough ago to try again. */
  private static final String TO_READ =
      "(attack_recorded_at IS NULL OR (attack_read_failed AND attack_recorded_at < now() - make_interval(mins => "
          + RETRY_FAILED_AFTER_MINUTES + ")))";

  /** The network's snapshots to read: not read yet, or a failed read due another try. */
  @Transactional(readOnly = true)
  public List<UUID> pending(UUID networkId) {
    return jdbc.queryForList(
        "SELECT id FROM network_snapshots WHERE network_id = ? AND " + TO_READ + " ORDER BY snapshot_order",
        UUID.class, networkId);
  }

  /** The capture to read for this snapshot, or null when it needn't be read. No lock is held. */
  @Transactional(readOnly = true)
  public UUID fileToRead(UUID snapshotId) {
    List<UUID> ids = jdbc.queryForList(
        "SELECT file_id FROM network_snapshots WHERE id = ? AND " + TO_READ, UUID.class, snapshotId);
    return ids.isEmpty() ? null : ids.get(0);
  }

  /**
   * Stores what reading the capture found, in a short transaction under the snapshot row's lock;
   * the investigation itself ran before, with no lock held. A snapshot someone else recorded
   * meanwhile is left as they wrote it.
   */
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public void write(UUID snapshotId, List<SeenTechnique> found, boolean failed) {
    if (jdbc.queryForList(
            "SELECT id FROM network_snapshots WHERE id = ? AND " + TO_READ + " FOR UPDATE", snapshotId)
        .isEmpty()) {
      return;
    }
    jdbc.update("DELETE FROM network_snapshot_techniques WHERE snapshot_id = ?", snapshotId);
    for (SeenTechnique t : found) {
      jdbc.update(
          "INSERT INTO network_snapshot_techniques (snapshot_id, technique_id, tactic_ids, technique_name)"
              + " VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING",
          snapshotId, truncate(t.techniqueId(), 12), truncate(String.join(",", t.tacticIds()), 100),
          truncate(t.name(), 255));
    }
    jdbc.update(
        "UPDATE network_snapshots SET attack_recorded_at = now(), attack_read_failed = ? WHERE id = ?",
        failed, snapshotId);
  }

  /** Marks a snapshot's read failed, so it is tried again later rather than on every look. */
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public void markFailed(UUID snapshotId) {
    jdbc.update(
        "UPDATE network_snapshots SET attack_recorded_at = now(), attack_read_failed = TRUE WHERE id = ?",
        snapshotId);
  }

  /** Each snapshot's recorded techniques, by snapshot id. */
  @Transactional(readOnly = true)
  public Map<UUID, Recorded> recorded(UUID networkId) {
    Map<UUID, State> states = new HashMap<>();
    jdbc.query(
        "SELECT id, attack_recorded_at, attack_read_failed FROM network_snapshots WHERE network_id = ?",
        rs -> {
          State s = rs.getTimestamp(2) == null ? State.PENDING : rs.getBoolean(3) ? State.FAILED : State.READ;
          states.put(rs.getObject(1, UUID.class), s);
        },
        networkId);
    Map<UUID, Map<String, SeenTechnique>> techniques = new HashMap<>();
    jdbc.query(
        "SELECT t.snapshot_id, t.technique_id, t.tactic_ids, t.technique_name FROM network_snapshot_techniques t"
            + " JOIN network_snapshots s ON s.id = t.snapshot_id WHERE s.network_id = ? ORDER BY t.technique_id",
        rs -> {
          techniques.computeIfAbsent(rs.getObject(1, UUID.class), k -> new LinkedHashMap<>())
              .put(rs.getString(2), new SeenTechnique(
                  rs.getString(2), Arrays.asList(rs.getString(3).split(",")), rs.getString(4)));
        },
        networkId);
    Map<UUID, Recorded> out = new HashMap<>();
    states.forEach((id, s) -> out.put(id, new Recorded(
        s, s == State.READ ? techniques.getOrDefault(id, Map.of()) : Map.of())));
    return out;
  }

  /**
   * Per snapshot, in order, the techniques new to the network; null when unknown, because this
   * snapshot's or an earlier one's techniques aren't read.
   */
  public static List<Map<String, SeenTechnique>> newToNetwork(List<Recorded> ordered) {
    List<Map<String, SeenTechnique>> out = new ArrayList<>();
    Set<String> seen = new HashSet<>();
    boolean known = true;
    for (Recorded r : ordered) {
      if (r == null || r.state() != State.READ) known = false;
      if (!known) {
        out.add(null);
        continue;
      }
      Map<String, SeenTechnique> fresh = new LinkedHashMap<>(r.techniques());
      fresh.keySet().removeAll(seen);
      out.add(fresh);
      seen.addAll(r.techniques().keySet());
    }
    return out;
  }

  /**
   * Makes the network's {@code ATTACK_TECHNIQUE_NEW} events match what is recorded. Locks the
   * network row, so two reconciles don't both add an event. An event that still holds keeps its
   * reviewed flag and notes; a snapshot whose answer is unknown keeps the events it has.
   */
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public void reconcile(UUID networkId) {
    if (jdbc.queryForList("SELECT id FROM networks WHERE id = ? FOR UPDATE", networkId).isEmpty()) return;
    List<NetworkSnapshotEntity> ordered = snapshots.findByNetworkIdOrderBySnapshotOrderAsc(networkId);
    Map<UUID, Recorded> recorded = recorded(networkId);
    reconcileEvents(ordered, ordered.stream().map(s -> recorded.get(s.getId())).toList());
  }

  /** Board-free seam: the reconcile over plain inputs. */
  void reconcileEvents(List<NetworkSnapshotEntity> ordered, List<Recorded> recorded) {
    List<Map<String, SeenTechnique>> fresh = newToNetwork(recorded);
    // The first snapshot has nothing before it, so no event: clears any left when the one before it
    // was removed.
    if (!ordered.isEmpty()) reconcile(ordered.get(0), null, Map.of());
    for (int i = 1; i < ordered.size(); i++) {
      if (fresh.get(i) != null) reconcile(ordered.get(i), ordered.get(i - 1), fresh.get(i));
    }
  }

  private void reconcile(NetworkSnapshotEntity s, NetworkSnapshotEntity previous, Map<String, SeenTechnique> wanted) {
    List<NetworkChangeEventEntity> have = events.findByToSnapshotId(s.getId()).stream()
        .filter(e -> e.getChangeType() == ChangeType.ATTACK_TECHNIQUE_NEW).toList();
    Set<String> kept = new HashSet<>();
    List<NetworkChangeEventEntity> gone = new ArrayList<>();
    for (NetworkChangeEventEntity e : have) {
      if (wanted.containsKey(e.getEntityKey()) && kept.add(e.getEntityKey())) {
        UUID from = e.getFromSnapshot() == null ? null : e.getFromSnapshot().getId();
        if (previous != null && !Objects.equals(from, previous.getId())) {
          e.setFromSnapshot(previous);
          events.save(e);
        }
      } else {
        gone.add(e);
      }
    }
    if (!gone.isEmpty()) events.deleteAll(gone);
    List<NetworkChangeEventEntity> added = new ArrayList<>();
    wanted.forEach((id, t) -> {
      if (!kept.contains(id)) added.add(event(s, previous, t));
    });
    if (!added.isEmpty()) events.saveAll(added);
  }

  static NetworkChangeEventEntity event(NetworkSnapshotEntity s, NetworkSnapshotEntity previous, SeenTechnique t) {
    Map<String, Object> value = new LinkedHashMap<>();
    value.put("techniqueId", t.techniqueId());
    if (t.name() != null) value.put("techniqueName", t.name());
    value.put("tacticIds", t.tacticIds());
    value.put("tacticNames", t.tacticIds().stream().map(AttackMatrix::tacticName).toList());
    return NetworkChangeEventEntity.builder()
        .network(s.getNetwork())
        .fromSnapshot(previous)
        .toSnapshot(s)
        .changeType(ChangeType.ATTACK_TECHNIQUE_NEW)
        .entityType(EntityType.ATTACK_TECHNIQUE)
        .entityKey(t.techniqueId())
        .newValue(value)
        .severity(Severity.WARNING)
        .detectedAt(LocalDateTime.now())
        .build();
  }

  private static String truncate(String s, int max) {
    return s == null || s.length() <= max ? s : s.substring(0, max);
  }
}
