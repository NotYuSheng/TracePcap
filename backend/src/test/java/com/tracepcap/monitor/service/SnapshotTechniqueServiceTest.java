package com.tracepcap.monitor.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.tracepcap.monitor.entity.NetworkChangeEventEntity;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity.ChangeType;
import com.tracepcap.monitor.entity.NetworkEntity;
import com.tracepcap.monitor.entity.NetworkSnapshotEntity;
import com.tracepcap.monitor.repository.NetworkChangeEventRepository;
import com.tracepcap.monitor.repository.NetworkRepository;
import com.tracepcap.monitor.repository.NetworkSnapshotRepository;
import com.tracepcap.monitor.spi.CaptureTechniques.SeenTechnique;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

/** A technique is new to a network the first time any snapshot shows it (#1482). */
class SnapshotTechniqueServiceTest {

  private final NetworkSnapshotRepository snapshots = mock(NetworkSnapshotRepository.class);
  private final NetworkChangeEventRepository events = mock(NetworkChangeEventRepository.class);
  private final NetworkEntity network = new NetworkEntity();
  private final List<NetworkSnapshotEntity> ordered = new ArrayList<>();
  /** Each snapshot's techniques; a missing entry is one that couldn't be read. */
  private final Map<UUID, Map<String, SeenTechnique>> recorded = new LinkedHashMap<>();

  private final SnapshotTechniqueService service =
      new SnapshotTechniqueService(null, null, snapshots, events, mock(NetworkRepository.class)) {
        @Override
        Map<String, SeenTechnique> techniques(NetworkSnapshotEntity s) {
          return recorded.get(s.getId());
        }
      };

  SnapshotTechniqueServiceTest() {
    network.setId(UUID.randomUUID());
    when(snapshots.findByNetworkIdOrderBySnapshotOrderAsc(network.getId())).thenReturn(ordered);
  }

  private NetworkSnapshotEntity snapshot(String... techniqueIds) {
    NetworkSnapshotEntity s = new NetworkSnapshotEntity();
    s.setId(UUID.randomUUID());
    s.setNetwork(network);
    s.setSnapshotOrder(ordered.size());
    ordered.add(s);
    Map<String, SeenTechnique> m = new LinkedHashMap<>();
    for (String id : techniqueIds) m.put(id, new SeenTechnique(id, List.of("TA0011"), null));
    recorded.put(s.getId(), m);
    return s;
  }

  @SuppressWarnings("unchecked")
  private List<String> added() {
    ArgumentCaptor<List<NetworkChangeEventEntity>> c = ArgumentCaptor.forClass(List.class);
    verify(events, org.mockito.Mockito.atLeastOnce()).saveAll(c.capture());
    return c.getAllValues().stream().flatMap(List::stream).map(NetworkChangeEventEntity::getEntityKey).toList();
  }

  @Test
  void aTechniqueIsNewOnlyTheFirstTimeAnySnapshotShowsIt() {
    snapshot("T1071");
    snapshot();               // gone for a week
    var third = snapshot("T1071", "T1219");
    service.refreshFrom(third);
    // T1071 was seen two snapshots back, so only T1219 is new.
    assertThat(added()).containsExactly("T1219");
  }

  @Test
  void anEventThatStillHoldsIsKept_andOneThatNoLongerDoesGoes() {
    snapshot();
    var second = snapshot("T1219");
    NetworkChangeEventEntity kept = SnapshotTechniqueService.event(second, ordered.get(0),
        new SeenTechnique("T1219", List.of("TA0011"), null));
    kept.setReviewed(true);
    NetworkChangeEventEntity stale = SnapshotTechniqueService.event(second, ordered.get(0),
        new SeenTechnique("T1071", List.of("TA0011"), null));
    when(events.findByToSnapshotId(second.getId())).thenReturn(List.of(kept, stale));

    service.refreshFrom(second);

    verify(events).deleteAll(List.of(stale));
    assertThat(added()).isEmpty();
    assertThat(kept.isReviewed()).isTrue();
    assertThat(kept.getChangeType()).isEqualTo(ChangeType.ATTACK_TECHNIQUE_NEW);
  }

  @Test
  void anUnreadSnapshotLeavesTheEventsAfterItAlone() {
    var first = snapshot("T1071");
    recorded.remove(first.getId()); // couldn't be read
    snapshot("T1071");
    service.refreshFrom(ordered.get(1));
    verify(events, never()).saveAll(anyList());
    verify(events, never()).findByToSnapshotId(any());
  }
}
