package com.tracepcap.monitor.service;

import com.tracepcap.monitor.event.SnapshotChainChangedEvent;
import com.tracepcap.monitor.repository.NetworkRepository;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

/**
 * Keeps a network's volume-spike events in step (#429), off the request: after its snapshots change
 * or its spike settings do, and once at startup. One run per network at a time; a request while one
 * runs makes it go round again.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class VolumeEventJobs {

  /** Published when a network's spike ratio or floor changes. */
  public record SettingsChanged(UUID networkId) {}

  private final VolumeEventStore store;
  private final NetworkRepository networks;
  private final Set<UUID> running = ConcurrentHashMap.newKeySet();
  private final Set<UUID> again = ConcurrentHashMap.newKeySet();

  @Async("artifactEventExecutor")
  @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
  public void onChainChanged(SnapshotChainChangedEvent e) {
    refresh(e.networkId());
  }

  @Async("artifactEventExecutor")
  @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT, fallbackExecution = true)
  public void onSettingsChanged(SettingsChanged e) {
    refresh(e.networkId());
  }

  @Async("artifactEventExecutor")
  @EventListener(ApplicationReadyEvent.class)
  public void onStartup() {
    for (UUID id : networks.findAll().stream().map(n -> n.getId()).toList()) refresh(id);
  }

  void refresh(UUID networkId) {
    if (!running.add(networkId)) {
      again.add(networkId);
      return;
    }
    try {
      do {
        again.remove(networkId);
        store.reconcile(networkId);
      } while (again.remove(networkId));
    } catch (Exception ex) {
      log.error("Volume events couldn't be reconciled for network {}: {}", networkId, ex.getMessage(), ex);
    } finally {
      running.remove(networkId);
    }
    if (again.remove(networkId)) refresh(networkId);
  }
}
