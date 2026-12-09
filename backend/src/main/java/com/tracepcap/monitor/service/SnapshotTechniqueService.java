package com.tracepcap.monitor.service;

import com.tracepcap.common.exception.ResourceNotFoundException;
import com.tracepcap.monitor.dto.SnapshotTechniquesDto;
import com.tracepcap.monitor.entity.NetworkSnapshotEntity;
import com.tracepcap.monitor.repository.NetworkRepository;
import com.tracepcap.monitor.repository.NetworkSnapshotRepository;
import com.tracepcap.monitor.service.SnapshotTechniqueStore.Recorded;
import com.tracepcap.monitor.service.SnapshotTechniqueStore.State;
import com.tracepcap.monitor.spi.CaptureTechniques.SeenTechnique;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * A network's techniques across its snapshots, for the tactic × snapshot grid (#1482). Reads only
 * what is recorded; snapshots not read yet are {@code PENDING}, and asking starts their reading in
 * the background, so the request never waits on an investigation.
 */
@Service
@RequiredArgsConstructor
public class SnapshotTechniqueService {

  private final SnapshotTechniqueStore store;
  private final SnapshotTechniqueJobs jobs;
  private final NetworkRepository networks;
  private final NetworkSnapshotRepository snapshots;

  @Transactional(readOnly = true)
  public List<SnapshotTechniquesDto> overview(UUID networkId) {
    if (!networks.existsById(networkId)) throw new ResourceNotFoundException("Network not found: " + networkId);
    List<NetworkSnapshotEntity> ordered = snapshots.findByNetworkIdOrderBySnapshotOrderAsc(networkId);
    Map<UUID, Recorded> recorded = store.recorded(networkId);
    List<Recorded> inOrder = ordered.stream()
        .map(s -> recorded.getOrDefault(s.getId(), new Recorded(State.PENDING, Map.of()))).toList();
    List<Map<String, SeenTechnique>> fresh = SnapshotTechniqueStore.newToNetwork(inOrder);
    // Not read yet, or a failed read due another try: start it in the background.
    if (!jobs.isRunning(networkId) && !store.pending(networkId).isEmpty()) {
      jobs.refreshLater(networkId);
    }
    List<SnapshotTechniquesDto> out = new ArrayList<>();
    for (int i = 0; i < ordered.size(); i++) {
      Recorded r = inOrder.get(i);
      Map<String, SeenTechnique> isNew = fresh.get(i);
      List<SnapshotTechniquesDto.TechniqueDto> rows = new ArrayList<>();
      r.techniques().values().forEach(t -> rows.add(new SnapshotTechniquesDto.TechniqueDto(
          t.techniqueId(), t.name(), t.tacticIds(), isNew == null ? null : isNew.containsKey(t.techniqueId()))));
      out.add(new SnapshotTechniquesDto(ordered.get(i).getId(), ordered.get(i).getSnapshotOrder(), r.state().name(), rows));
    }
    return out;
  }
}
