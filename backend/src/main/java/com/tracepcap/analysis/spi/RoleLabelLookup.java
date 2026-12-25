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
      boolean stale) {

    /**
     * Whether it can be taken as settled: {@code stale} (the host drifted from it), {@code
     * unconfirmed} (an AI suggestion nobody confirmed) or {@code confirmed}. Every surface shows
     * this beside the label, so a guess never reads as the analyst's.
     */
    public String status() {
      return stale ? "stale" : confirmed ? "confirmed" : "unconfirmed";
    }
  }

  /** The capture's labels; empty when none. */
  List<RoleLabel> labelsFor(UUID fileId);

  /**
   * Each host's label by address, else by its MAC (labels follow a device's MAC, #363): the one
   * resolution the board, the chat and reports share.
   */
  static java.util.Map<String, RoleLabel> byHost(
      List<RoleLabel> labels, java.util.Collection<HostClassificationLookup.HostFacts> hosts) {
    java.util.Map<String, RoleLabel> byIp = new java.util.HashMap<>();
    java.util.Map<String, RoleLabel> byMac = new java.util.HashMap<>();
    if (labels != null) {
      for (RoleLabel r : labels) {
        if (r.entityKey() == null) continue;
        if ("MAC".equalsIgnoreCase(r.entityType())) byMac.put(r.entityKey().toLowerCase(java.util.Locale.ROOT), r);
        else byIp.put(r.entityKey(), r);
      }
    }
    java.util.Map<String, RoleLabel> out = new java.util.HashMap<>(byIp);
    if (hosts != null) {
      for (var h : hosts) {
        if (h.ip() == null || out.containsKey(h.ip()) || h.mac() == null) continue;
        RoleLabel r = byMac.get(h.mac().toLowerCase(java.util.Locale.ROOT));
        if (r != null) out.put(h.ip(), r);
      }
    }
    return out;
  }
}
