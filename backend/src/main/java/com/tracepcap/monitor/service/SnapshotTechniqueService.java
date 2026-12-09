package com.tracepcap.monitor.service;

import com.tracepcap.common.attack.AttackMatrix;
import com.tracepcap.monitor.dto.SnapshotTechniquesDto;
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
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * ATT&amp;CK techniques across a network's snapshots (#1482): each snapshot's are recorded once, and
 * a technique no earlier snapshot showed raises an {@code ATTACK_TECHNIQUE_NEW} change event.
 *
 * <p>"Earlier" is every snapshot before it, not just the previous one: a technique that comes and
 * goes is new only the first time. A snapshot added in the middle can make a later one's technique
 * no longer new, so the events are reconciled from the changed snapshot to the end; an event that
 * still holds keeps its reviewed flag and notes.
 *
 * <p>A snapshot's techniques are read when it is first compared, after the analyst's calls on its
 * capture at that time; a later dismissal doesn't take back an event already raised.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SnapshotTechniqueService {

  private final CaptureTechniques captureTechniques;
  private final JdbcTemplate jdbc;
  private final NetworkSnapshotRepository snapshots;
  private final NetworkChangeEventRepository events;
  private final com.tracepcap.monitor.repository.NetworkRepository networks;

  /**
   * Each snapshot's techniques in order, marking the ones new to the network (#1482). Reads, and
   * records, a snapshot's techniques the first time it is asked for, like comparing it does.
   */
  @org.springframework.transaction.annotation.Transactional
  public List<SnapshotTechniquesDto> overview(java.util.UUID networkId) {
    if (!networks.existsById(networkId)) {
      throw new com.tracepcap.common.exception.ResourceNotFoundException("Network not found: " + networkId);
    }
    List<SnapshotTechniquesDto> out = new ArrayList<>();
    Set<String> seen = new HashSet<>();
    for (NetworkSnapshotEntity s : snapshots.findByNetworkIdOrderBySnapshotOrderAsc(networkId)) {
      Map<String, SeenTechnique> here = techniques(s);
      if (here == null) {
        out.add(new SnapshotTechniquesDto(s.getId(), s.getSnapshotOrder(), false, List.of()));
        continue;
      }
      List<SnapshotTechniquesDto.TechniqueDto> rows = new ArrayList<>();
      here.values().forEach(t -> rows.add(new SnapshotTechniquesDto.TechniqueDto(
          t.techniqueId(), t.name(), t.tacticIds(), !seen.contains(t.techniqueId()))));
      seen.addAll(here.keySet());
      out.add(new SnapshotTechniquesDto(s.getId(), s.getSnapshotOrder(), true, rows));
    }
    return out;
  }

  /** Reconciles the new-technique events of {@code from} and every snapshot after it. */
  public void refreshFrom(NetworkSnapshotEntity from) {
    List<NetworkSnapshotEntity> ordered =
        snapshots.findByNetworkIdOrderBySnapshotOrderAsc(from.getNetwork().getId());
    Set<String> seen = new HashSet<>();
    boolean known = true;
    for (int i = 0; i < ordered.size(); i++) {
      NetworkSnapshotEntity s = ordered.get(i);
      Map<String, SeenTechnique> here = techniques(s);
      if (i > 0 && s.getSnapshotOrder() >= from.getSnapshotOrder()) {
        // Unknown when this snapshot's, or an earlier one's, couldn't be read: leave its events be.
        if (known && here != null) reconcile(s, ordered.get(i - 1), newTo(here, seen));
      }
      if (here == null) known = false;
      else seen.addAll(here.keySet());
    }
  }

  /** The techniques {@code here} that aren't in {@code seen}, in their order. */
  static Map<String, SeenTechnique> newTo(Map<String, SeenTechnique> here, Set<String> seen) {
    Map<String, SeenTechnique> out = new LinkedHashMap<>(here);
    out.keySet().removeAll(seen);
    return out;
  }

  /** The snapshot's techniques by id, recorded on first read; null when its capture can't be read. */
  Map<String, SeenTechnique> techniques(NetworkSnapshotEntity s) {
    if (s.getAttackRecordedAt() == null) {
      List<SeenTechnique> found;
      try {
        found = captureTechniques.forFile(s.getFile().getId());
      } catch (Exception e) {
        log.warn("Couldn't read the ATT&CK techniques of snapshot {}: {}", s.getId(), e.getMessage());
        return null;
      }
      jdbc.update("DELETE FROM network_snapshot_techniques WHERE snapshot_id = ?", s.getId());
      for (SeenTechnique t : found) {
        jdbc.update(
            "INSERT INTO network_snapshot_techniques (snapshot_id, technique_id, tactic_ids, technique_name)"
                + " VALUES (?, ?, ?, ?)",
            s.getId(), t.techniqueId(), String.join(",", t.tacticIds()), truncate(t.name(), 255));
      }
      s.setAttackRecordedAt(LocalDateTime.now());
      snapshots.save(s);
    }
    Map<String, SeenTechnique> out = new LinkedHashMap<>();
    jdbc.query(
        "SELECT technique_id, tactic_ids, technique_name FROM network_snapshot_techniques"
            + " WHERE snapshot_id = ? ORDER BY technique_id",
        rs -> {
          out.put(rs.getString(1), new SeenTechnique(
              rs.getString(1), Arrays.asList(rs.getString(2).split(",")), rs.getString(3)));
        },
        s.getId());
    return out;
  }

  /** Makes the snapshot's new-technique events exactly {@code wanted}, keeping those that stay. */
  private void reconcile(
      NetworkSnapshotEntity s, NetworkSnapshotEntity previous, Map<String, SeenTechnique> wanted) {
    List<NetworkChangeEventEntity> have = events.findByToSnapshotId(s.getId()).stream()
        .filter(e -> e.getChangeType() == ChangeType.ATTACK_TECHNIQUE_NEW).toList();
    Set<String> kept = new HashSet<>();
    List<NetworkChangeEventEntity> gone = new ArrayList<>();
    for (NetworkChangeEventEntity e : have) {
      if (wanted.containsKey(e.getEntityKey()) && kept.add(e.getEntityKey())) {
        if (!Objects.equals(e.getFromSnapshot() == null ? null : e.getFromSnapshot().getId(), previous.getId())) {
          e.setFromSnapshot(previous);
          events.save(e);
        }
      } else {
        gone.add(e);
      }
    }
    events.deleteAll(gone);
    List<NetworkChangeEventEntity> added = new ArrayList<>();
    wanted.forEach((id, t) -> {
      if (!kept.contains(id)) added.add(event(s, previous, t));
    });
    events.saveAll(added);
  }

  static NetworkChangeEventEntity event(
      NetworkSnapshotEntity s, NetworkSnapshotEntity previous, SeenTechnique t) {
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
