package com.tracepcap.monitor.service;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

/** One run per network; a request while one runs makes it go round again (#1482). */
class SnapshotTechniqueJobsTest {

  @Test
  void aRequestDuringARunMakesItGoRoundAgain_notRunTwiceAtOnce() {
    SnapshotTechniqueStore store = mock(SnapshotTechniqueStore.class);
    SnapshotTechniqueJobs jobs = new SnapshotTechniqueJobs(store);
    UUID net = UUID.randomUUID();
    UUID snap = UUID.randomUUID();
    AtomicReference<Boolean> first = new AtomicReference<>(true);
    when(store.pending(net)).thenAnswer(i -> {
      if (first.getAndSet(false)) jobs.refresh(net); // arrives mid-run: must not run inside it
      return List.of(snap);
    });

    jobs.refresh(net);

    verify(store, times(2)).pending(net);
    verify(store, times(2)).record(snap);
    verify(store, times(2)).reconcile(net);
  }
}
