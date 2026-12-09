package com.tracepcap.monitor.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.tracepcap.monitor.entity.NetworkChangeEventEntity;
import com.tracepcap.monitor.entity.NetworkEntity;
import com.tracepcap.monitor.entity.NetworkSnapshotEntity;
import com.tracepcap.monitor.repository.NetworkChangeEventRepository;
import com.tracepcap.monitor.service.SnapshotTechniqueStore.Recorded;
import com.tracepcap.monitor.service.SnapshotTechniqueStore.State;
import com.tracepcap.monitor.spi.CaptureTechniques.SeenTechnique;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

/** A technique is new to a network the first time any snapshot shows it (#1482). */
class SnapshotTechniqueStoreTest {

  private final NetworkChangeEventRepository events = mock(NetworkChangeEventRepository.class);
  private final SnapshotTechniqueStore store = new SnapshotTechniqueStore(null, null, null, events);
  private final NetworkEntity network = new NetworkEntity();
  private final List<NetworkSnapshotEntity> ordered = new ArrayList<>();

  private static Recorded read(String... ids) {
    Map<String, SeenTechnique> m = new LinkedHashMap<>();
    for (String id : ids) m.put(id, new SeenTechnique(id, List.of("TA0011"), null));
    return new Recorded(State.READ, m);
  }

  private NetworkSnapshotEntity snapshot() {
    NetworkSnapshotEntity s = new NetworkSnapshotEntity();
    s.setId(UUID.randomUUID());
    s.setNetwork(network);
    s.setSnapshotOrder(ordered.size());
    ordered.add(s);
    return s;
  }

  @Test
  void aTechniqueIsNewOnlyTheFirstTimeAnySnapshotShowsIt() {
    var fresh = SnapshotTechniqueStore.newToNetwork(List.of(read("T1071"), read(), read("T1071", "T1219")));
    assertThat(fresh.get(2)).containsOnlyKeys("T1219");
  }

  @Test
  void afterAnUnreadSnapshotNothingIsKnown() {
    var fresh = SnapshotTechniqueStore.newToNetwork(List.of(
        read("T1071"), new Recorded(State.FAILED, Map.of()), read("T1219")));
    assertThat(fresh.get(0)).containsOnlyKeys("T1071");
    assertThat(fresh.get(1)).isNull();
    assertThat(fresh.get(2)).isNull();
  }

  @SuppressWarnings("unchecked")
  @Test
  void reconcileAddsTheMissing_keepsWhatHolds_andDropsWhatNoLongerDoes() {
    var first = snapshot();
    var second = snapshot();
    var kept = SnapshotTechniqueStore.event(second, first, new SeenTechnique("T1219", List.of("TA0011"), null));
    kept.setReviewed(true);
    kept.setNotes("ours");
    var stale = SnapshotTechniqueStore.event(second, first, new SeenTechnique("T1105", List.of("TA0011"), null));
    when(events.findByToSnapshotId(second.getId())).thenReturn(List.of(kept, stale));

    // T1105 is in the first snapshot, so not new in the second; T1571 is.
    store.reconcileEvents(ordered, List.of(read("T1105"), read("T1105", "T1219", "T1571")));

    verify(events).deleteAll(List.of(stale));
    ArgumentCaptor<List<NetworkChangeEventEntity>> added = ArgumentCaptor.forClass(List.class);
    verify(events).saveAll(added.capture());
    assertThat(added.getValue()).extracting(NetworkChangeEventEntity::getEntityKey).containsExactly("T1571");
    assertThat(kept.isReviewed()).isTrue();
    assertThat(kept.getNotes()).isEqualTo("ours");
  }

  @Test
  void aSnapshotWhoseAnswerIsUnknownKeepsItsEvents() {
    snapshot();
    var second = snapshot();
    store.reconcileEvents(ordered, List.of(new Recorded(State.PENDING, Map.of()), read("T1219")));
    verify(events, never()).findByToSnapshotId(second.getId());
    verify(events, never()).saveAll(anyList());
  }

  /** When the first snapshot is removed, the one that becomes first has nothing before it (#1482). */
  @Test
  void theFirstSnapshotKeepsNoNewTechniqueEvent() {
    var first = snapshot();
    var leftOver = SnapshotTechniqueStore.event(first, null, new SeenTechnique("T1219", List.of("TA0011"), null));
    when(events.findByToSnapshotId(first.getId())).thenReturn(List.of(leftOver));
    store.reconcileEvents(ordered, List.of(read("T1219")));
    verify(events).deleteAll(List.of(leftOver));
  }
}
