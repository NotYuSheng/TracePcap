package com.tracepcap.monitor.service;

import com.tracepcap.common.exception.ResourceNotFoundException;
import com.tracepcap.common.net.IpLocality;
import com.tracepcap.monitor.dto.TopTalkerDto;
import com.tracepcap.monitor.entity.NetworkSnapshotEntity;
import com.tracepcap.monitor.repository.NetworkSnapshotRepository;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** The hosts that moved the most in a snapshot, each against its usual (#429). */
@Service
@RequiredArgsConstructor
public class TopTalkerService {

  /** What to rank by. */
  public enum By { TOTAL, SENT, FLOWS }

  private final NetworkSnapshotRepository snapshots;
  private final HostVolumes volumes;
  private final ChangeDetectionService detection;

  @Transactional(readOnly = true)
  public List<TopTalkerDto> topTalkers(UUID networkId, UUID snapshotId, By by, int limit, boolean localOnly) {
    List<NetworkSnapshotEntity> ordered = snapshots.findByNetworkIdWithFileOrderBySnapshotOrderAsc(networkId);
    int at = -1;
    for (int i = 0; i < ordered.size(); i++) if (ordered.get(i).getId().equals(snapshotId)) at = i;
    if (at < 0) throw new ResourceNotFoundException("Snapshot not found in this network: " + snapshotId);
    var locality = detection.localityFor(ordered.get(at));
    Map<String, HostVolumes.Volume> now = volumes.of(ordered.get(at).getFile().getId());
    List<Map<String, HostVolumes.Volume>> earlier = new ArrayList<>();
    for (int i = Math.max(0, at - VolumeBaseline.MAX_CAPTURES); i < at; i++) {
      earlier.add(volumes.of(ordered.get(i).getFile().getId()));
    }
    Comparator<Map.Entry<String, HostVolumes.Volume>> order = switch (by) {
      case SENT -> Comparator.comparingLong(e -> e.getValue().sent());
      case FLOWS -> Comparator.comparingLong(e -> e.getValue().flows());
      default -> Comparator.comparingLong(e -> e.getValue().total());
    };
    return now.entrySet().stream()
        .filter(e -> IpLocality.isHostAddress(e.getKey()))
        .filter(e -> !localOnly || locality.isLocal(e.getKey()))
        .sorted(order.reversed())
        .limit(Math.max(1, Math.min(limit, 100)))
        .map(e -> {
          var v = e.getValue();
          VolumeBaseline.Usual u = VolumeBaseline.of(e.getKey(), earlier);
          return new TopTalkerDto(e.getKey(), v.sent(), v.received(), v.total(), v.flows(),
              u == null ? null : u.sent(), u == null ? null : u.total(),
              u == null || u.sent() <= 0 ? null : round(VolumeBaseline.ratio(v.sent(), u.sent())),
              u == null || u.total() <= 0 ? null : round(VolumeBaseline.ratio(v.total(), u.total())),
              locality.isLocal(e.getKey()));
        })
        .toList();
  }

  private static double round(double v) {
    return Math.round(v * 10) / 10.0;
  }
}
