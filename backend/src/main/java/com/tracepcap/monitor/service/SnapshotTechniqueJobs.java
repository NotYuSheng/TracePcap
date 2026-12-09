package com.tracepcap.monitor.service;

import com.tracepcap.monitor.event.SnapshotChainChangedEvent;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

/**
 * Records a network's snapshot techniques and reconciles its new-technique events (#1482), off the
 * request on an executor of its own that drops work when full rather than running it on the caller:
 * reading a capture's techniques investigates it. One run per network at a time; a request while
 * one runs makes it go round again. A snapshot that fails is marked so, and the run goes on.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class SnapshotTechniqueJobs {

  private final SnapshotTechniqueStore store;
  private final com.tracepcap.monitor.spi.CaptureTechniques captureTechniques;
  private final Set<UUID> running = ConcurrentHashMap.newKeySet();
  private final Set<UUID> again = ConcurrentHashMap.newKeySet();

  /** After a snapshot change commits. */
  @Async("attackTechniqueExecutor")
  @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
  public void onChainChanged(SnapshotChainChangedEvent e) {
    refresh(e.networkId());
  }

  /** For a reader that found snapshots not read yet: the backfill after an upgrade. */
  @Async("attackTechniqueExecutor")
  public void refreshLater(UUID networkId) {
    refresh(networkId);
  }

  void refresh(UUID networkId) {
    if (!running.add(networkId)) {
      again.add(networkId);
      return;
    }
    try {
      do {
        again.remove(networkId);
        for (UUID snapshot : store.pending(networkId)) read(snapshot);
        store.reconcile(networkId);
      } while (again.remove(networkId));
    } catch (Exception ex) {
      log.error("ATT&CK techniques couldn't be refreshed for network {}: {}", networkId, ex.getMessage(), ex);
    } finally {
      running.remove(networkId);
    }
    // A request that came between the last check and the release.
    if (again.remove(networkId)) refresh(networkId);
  }

  /** Reads one snapshot's capture with no lock held, then stores it; any failure marks it failed. */
  private void read(UUID snapshotId) {
    try {
      UUID fileId = store.fileToRead(snapshotId);
      if (fileId == null) return;
      List<com.tracepcap.monitor.spi.CaptureTechniques.SeenTechnique> found = List.of();
      boolean failed = false;
      try {
        found = captureTechniques.forFile(fileId);
      } catch (Exception e) {
        log.warn("Couldn't read the ATT&CK techniques of snapshot {}: {}", snapshotId, e.getMessage());
        failed = true;
      }
      store.write(snapshotId, found, failed);
    } catch (Exception e) {
      log.warn("Couldn't record the ATT&CK techniques of snapshot {}: {}", snapshotId, e.getMessage());
      try {
        store.markFailed(snapshotId);
      } catch (Exception again) {
        log.warn("Couldn't mark snapshot {} failed: {}", snapshotId, again.getMessage());
      }
    }
  }

  /** Whether a run is going for the network. */
  public boolean isRunning(UUID networkId) {
    return running.contains(networkId);
  }
}
