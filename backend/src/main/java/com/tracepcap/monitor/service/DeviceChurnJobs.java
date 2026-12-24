package com.tracepcap.monitor.service;

import com.tracepcap.monitor.event.SnapshotChainChangedEvent;
import com.tracepcap.monitor.repository.NetworkRepository;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;
import org.springframework.transaction.event.TransactionPhase;
import org.springframework.transaction.event.TransactionalEventListener;

/**
 * Re-applies a network's device links to its change events (#648) after its snapshots change,
 * which rebuilds them, and once at startup. Off the request; idempotent.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class DeviceChurnJobs {

  private final DeviceChurnResolver resolver;
  private final NetworkRepository networks;

  @Async("artifactEventExecutor")
  @TransactionalEventListener(phase = TransactionPhase.AFTER_COMMIT)
  public void onChainChanged(SnapshotChainChangedEvent e) {
    refresh(e.networkId());
  }

  @Async("artifactEventExecutor")
  @EventListener(ApplicationReadyEvent.class)
  public void onStartup() {
    for (UUID id : networks.findAll().stream().map(n -> n.getId()).toList()) refresh(id);
  }

  void refresh(UUID networkId) {
    try {
      resolver.reconcile(networkId);
    } catch (Exception ex) {
      log.error("Device links couldn't be applied to network {}'s events: {}", networkId, ex.getMessage(), ex);
    }
  }
}
