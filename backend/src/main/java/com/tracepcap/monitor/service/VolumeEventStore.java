package com.tracepcap.monitor.service;

import com.tracepcap.common.net.IpLocality;
import com.tracepcap.common.net.LocalityRules;
import com.tracepcap.common.text.Humanize;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity.ChangeType;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity.EntityType;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity.Severity;
import com.tracepcap.monitor.entity.NetworkEntity;
import com.tracepcap.monitor.entity.NetworkSnapshotEntity;
import com.tracepcap.monitor.repository.NetworkChangeEventRepository;
import com.tracepcap.monitor.repository.NetworkSnapshotRepository;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * A network's VOLUME_SPIKE events (#429): a host inside the network that moved far more than its
 * usual (the median of its earlier captures, {@link VolumeBaseline}), past the network's ratio and
 * byte floor. What it sent is the exfiltration lens (WARNING); all it moved is the INFO one.
 *
 * <p>Reconciled, not appended: a spike depends on every capture before it, so adding, removing or
 * reordering one, or changing the settings, can make or unmake one anywhere in the chain. Events
 * still due keep their review.
 */
@Service
@RequiredArgsConstructor
public class VolumeEventStore {

  private final JdbcTemplate jdbc;
  private final NetworkSnapshotRepository snapshots;
  private final NetworkChangeEventRepository events;
  private final HostVolumes volumes;
  private final ChangeDetectionService detection;

  /** An event a snapshot should have, by host. */
  record Wanted(String ip, Severity severity, Map<String, Object> oldValue, Map<String, Object> newValue) {}

  @Transactional
  public void reconcile(UUID networkId) {
    if (jdbc.queryForList("SELECT id FROM networks WHERE id = ? FOR UPDATE", networkId).isEmpty()) return;
    List<NetworkSnapshotEntity> ordered = snapshots.findByNetworkIdWithFileOrderBySnapshotOrderAsc(networkId);
    if (ordered.isEmpty()) return;
    NetworkEntity network = ordered.get(0).getNetwork();
    List<Map<String, HostVolumes.Volume>> byCapture = new ArrayList<>();
    for (NetworkSnapshotEntity s : ordered) byCapture.add(volumes.of(s.getFile().getId()));
    for (int i = 0; i < ordered.size(); i++) {
      Map<String, Wanted> wanted = i < VolumeBaseline.MIN_CAPTURES ? Map.of()
          : wanted(byCapture.get(i), byCapture.subList(0, i), detection.localityFor(ordered.get(i)),
              network.getVolumeSpikeRatio(), network.getVolumeSpikeMinBytes());
      apply(ordered.get(i), i == 0 ? null : ordered.get(i - 1), wanted);
    }
  }

  /** The spikes in one capture against those before it. Pure but for the locality it's given. */
  static Map<String, Wanted> wanted(Map<String, HostVolumes.Volume> now, List<Map<String, HostVolumes.Volume>> earlier,
      LocalityRules locality, double ratio, long minBytes) {
    Map<String, Wanted> out = new LinkedHashMap<>();
    now.forEach((ip, v) -> {
      if (!IpLocality.isHostAddress(ip) || !locality.isLocal(ip)) return;
      VolumeBaseline.Usual usual = VolumeBaseline.of(ip, earlier);
      if (usual == null) return;
      double sentRatio = VolumeBaseline.ratio(v.sent(), usual.sent());
      double totalRatio = VolumeBaseline.ratio(v.total(), usual.total());
      boolean sent = v.sent() >= minBytes && sentRatio >= ratio;
      boolean total = v.total() >= minBytes && totalRatio >= ratio;
      if (!sent && !total) return;
      Map<String, Object> was = new LinkedHashMap<>();
      was.put("sent", usual.sent());
      was.put("total", usual.total());
      was.put("captures", usual.captures());
      Map<String, Object> is = new LinkedHashMap<>();
      is.put("sent", v.sent());
      is.put("received", v.received());
      is.put("total", v.total());
      is.put("flows", v.flows());
      is.put("lens", sent ? "sent" : "total");
      is.put("ratio", Math.round((sent ? sentRatio : totalRatio) * 10) / 10.0);
      is.put("summary", ip + (sent
          ? " sent " + Humanize.bytes(v.sent()) + ", " + times(sentRatio) + " its usual " + Humanize.bytes(usual.sent())
          : " moved " + Humanize.bytes(v.total()) + ", " + times(totalRatio) + " its usual " + Humanize.bytes(usual.total())));
      out.put(ip, new Wanted(ip, sent ? Severity.WARNING : Severity.INFO, was, is));
    });
    return out;
  }

  private static String times(double ratio) {
    return (ratio >= 10 ? Long.toString(Math.round(ratio)) : String.format(java.util.Locale.ROOT, "%.1f", ratio)) + "×";
  }

  private void apply(NetworkSnapshotEntity s, NetworkSnapshotEntity previous, Map<String, Wanted> wanted) {
    List<NetworkChangeEventEntity> have = events.findByToSnapshotId(s.getId()).stream()
        .filter(e -> e.getChangeType() == ChangeType.VOLUME_SPIKE)
        .toList();
    Map<String, Wanted> left = new HashMap<>(wanted);
    List<NetworkChangeEventEntity> gone = new ArrayList<>();
    List<NetworkChangeEventEntity> changed = new ArrayList<>();
    for (NetworkChangeEventEntity e : have) {
      Wanted w = left.remove(e.getEntityKey());
      if (w == null) {
        gone.add(e);
        continue;
      }
      UUID from = e.getFromSnapshot() == null ? null : e.getFromSnapshot().getId();
      boolean moved = previous != null && !Objects.equals(from, previous.getId());
      if (moved || e.getSeverity() != w.severity() || !Objects.equals(e.getNewValue(), w.newValue())
          || !Objects.equals(e.getOldValue(), w.oldValue())) {
        if (moved) e.setFromSnapshot(previous);
        e.setSeverity(w.severity());
        e.setOldValue(w.oldValue());
        e.setNewValue(w.newValue());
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
          .changeType(ChangeType.VOLUME_SPIKE)
          .entityType(EntityType.TRAFFIC)
          .entityKey(w.ip())
          .oldValue(w.oldValue())
          .newValue(w.newValue())
          .severity(w.severity())
          .detectedAt(LocalDateTime.now())
          .build());
    }
    if (!added.isEmpty()) events.saveAll(added);
  }
}
