package com.tracepcap.monitor.service;

import com.tracepcap.monitor.entity.DeviceLinkEntity;
import com.tracepcap.monitor.repository.DeviceLinkRepository;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * A device that changed its MAC (#648). Once an analyst links two MACs as one device, the
 * hand-over between them (the earlier MAC's MAC_REMOVED, the later one's MAC_ADDED, at that
 * snapshot or after) isn't a device leaving and another arriving: those events are marked reviewed,
 * with a note naming the device and the decision. Undoing the link reopens exactly those.
 *
 * <p>Events someone reviewed by hand are never touched. Runs when a link is decided, and after a
 * network's snapshots change (which rebuilds its events), so it holds for later hand-overs too.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class DeviceChurnResolver {

  private final JdbcTemplate jdbc;
  private final DeviceLinkRepository links;

  /** MAC spelled the way links store it: lower case, colons. */
  private static final String KEY = "lower(replace(e.entity_key, '-', ':'))";

  /** Resolves the hand-overs every "same" link in the network explains. */
  @Transactional
  public int reconcile(UUID networkId) {
    int n = 0;
    for (DeviceLinkEntity l : links.findByNetworkIdOrderByIdAsc(networkId)) {
      if (DeviceLinkEntity.SAME.equals(l.getDecision())) n += resolve(l);
    }
    if (n > 0) log.info("Network {}: {} MAC change event(s) explained by device links", networkId, n);
    return n;
  }

  /**
   * The events of one link's hand-over: one MAC removed, then (at that snapshot or later) the
   * other added. Either direction, since the link doesn't say which MAC came first.
   */
  @Transactional
  public int resolve(DeviceLinkEntity l) {
    if (!DeviceLinkEntity.SAME.equals(l.getDecision())) return 0;
    String sql =
        "WITH ev AS ("
            + " SELECT e.id, e.change_type, " + KEY + " AS mac, s.snapshot_order AS ord"
            + " FROM network_change_events e JOIN network_snapshots s ON s.id = e.to_snapshot_id"
            + " WHERE e.network_id = ? AND e.change_type IN ('MAC_ADDED', 'MAC_REMOVED')"
            + "   AND " + KEY + " IN (?, ?)),"
            + " hit AS ("
            + " SELECT r.id FROM ev r JOIN ev a ON a.change_type = 'MAC_ADDED' AND a.mac <> r.mac AND a.ord >= r.ord"
            + "  WHERE r.change_type = 'MAC_REMOVED'"
            + " UNION SELECT a.id FROM ev a JOIN ev r ON r.change_type = 'MAC_REMOVED' AND r.mac <> a.mac AND a.ord >= r.ord"
            + "  WHERE a.change_type = 'MAC_ADDED')"
            + " UPDATE network_change_events e SET reviewed = true, resolved_by_link = ?, notes = ?"
            + " FROM hit WHERE e.id = hit.id AND e.reviewed = false";
    return jdbc.update(sql, l.getNetworkId(), l.getMacA(), l.getMacB(), l.getId(), note(l));
  }

  /** Before a link is undone: its events are open again, as they were. */
  @Transactional
  public int reopen(Long linkId) {
    return jdbc.update(
        "UPDATE network_change_events SET reviewed = false, notes = NULL, resolved_by_link = NULL"
            + " WHERE resolved_by_link = ?",
        linkId);
  }

  static String note(DeviceLinkEntity l) {
    return "One device that changed its MAC (" + l.getMacA() + " and " + l.getMacB() + "), as "
        + (l.getActor() == null ? "an analyst" : l.getActor()) + " linked them: " + l.getReason();
  }
}
