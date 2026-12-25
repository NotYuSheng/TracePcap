package com.tracepcap.analysis.spi;

import java.util.List;
import java.util.UUID;

/**
 * Read port for the role labels an analyst (or the AI, then confirmed) gave a capture's hosts
 * ("Payroll file server", "Guest Wi-Fi AP", #369). Owned here so the knowledge board, the chat
 * and reports can read them without depending on the insights module that stores them; insights
 * implements it, the dependency pointing feature → analysis (#416).
 */
public interface RoleLabelLookup {

  /**
   * One label. {@code entityType} is {@code IP} or {@code MAC}; {@code stale} means the host's
   * behaviour has drifted since the label was given (#363), so it may no longer hold.
   */
  record RoleLabel(
      String entityType, String entityKey, String label, String description, boolean confirmed,
      boolean stale) {}

  /** The capture's labels; empty when none. */
  List<RoleLabel> labelsFor(UUID fileId);
}
