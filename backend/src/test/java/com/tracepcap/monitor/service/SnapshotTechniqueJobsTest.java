package com.tracepcap.monitor.service;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.tracepcap.monitor.spi.CaptureTechniques;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;

/** One run per network; a failed snapshot is marked and the run goes on (#1482). */
class SnapshotTechniqueJobsTest {

  private final SnapshotTechniqueStore store = mock(SnapshotTechniqueStore.class);
  private final CaptureTechniques capture = mock(CaptureTechniques.class);
  private final SnapshotTechniqueJobs jobs = new SnapshotTechniqueJobs(store, capture);
  private final UUID net = UUID.randomUUID();

  @Test
  void aRequestDuringARunMakesItGoRoundAgain_notRunTwiceAtOnce() {
    UUID snap = UUID.randomUUID();
    UUID file = UUID.randomUUID();
    AtomicBoolean first = new AtomicBoolean(true);
    when(store.pending(net)).thenAnswer(i -> {
      if (first.getAndSet(false)) jobs.refresh(net); // arrives mid-run: must not run inside it
      return List.of(snap);
    });
    when(store.fileToRead(snap)).thenReturn(file);
    when(capture.forFile(file)).thenReturn(List.of());

    jobs.refresh(net);

    verify(store, times(2)).pending(net);
    verify(store, times(2)).write(snap, List.of(), false);
    verify(store, times(2)).reconcile(net);
  }

  @Test
  void aSnapshotThatCantBeStoredIsMarkedFailed_andTheOthersStillGo() {
    UUID bad = UUID.randomUUID();
    UUID good = UUID.randomUUID();
    when(store.pending(net)).thenReturn(List.of(bad, good));
    when(store.fileToRead(any())).thenReturn(UUID.randomUUID());
    when(capture.forFile(any())).thenReturn(List.of());
    doThrow(new RuntimeException("value too long")).when(store).write(eq(bad), anyList(), anyBoolean());

    jobs.refresh(net);

    verify(store).markFailed(bad);
    verify(store).write(eq(good), anyList(), eq(false));
    verify(store).reconcile(net);
  }

  @Test
  void anInvestigationThatThrowsIsStoredAsFailed() {
    UUID snap = UUID.randomUUID();
    when(store.pending(net)).thenReturn(List.of(snap));
    when(store.fileToRead(snap)).thenReturn(UUID.randomUUID());
    when(capture.forFile(any())).thenThrow(new RuntimeException("pool exhausted"));

    jobs.refresh(net);

    verify(store).write(snap, List.of(), true);
  }
}
