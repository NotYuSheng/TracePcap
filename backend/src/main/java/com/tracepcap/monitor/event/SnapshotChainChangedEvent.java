package com.tracepcap.monitor.event;

import java.util.UUID;

/**
 * A network's snapshots changed: one added, edited, removed, or the order repaired (#1482).
 * Published inside the change's transaction; the ATT&amp;CK techniques are recorded and their
 * events reconciled after commit, off the request.
 */
public record SnapshotChainChangedEvent(UUID networkId) {}
