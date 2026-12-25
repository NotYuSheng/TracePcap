package com.tracepcap.analysis.service;

import com.tracepcap.analysis.repository.IpGeoInfoRepository;
import com.tracepcap.common.db.ClusterLock;
import java.util.ArrayList;
import java.util.List;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

/**
 * Fills in the owner (ASN and org) of addresses the offline database cached before it could
 * read one (#295). Until the ASN database was bundled, every offline lookup cached a country and
 * no owner; the views that read the cache directly (where the traffic goes, the host panel, the
 * knowledge board) would have shown them as unknown until each capture was analysed again.
 *
 * <p>Local only: it reads the bundled ASN database, never the network. It runs during startup,
 * before the web server takes requests and before the startup jobs (Monitor's change detection
 * among them) run, so nothing reads a half-filled cache: one side of a capture comparison with
 * owners and the other without would raise a "new ASN" event for every organisation. Other
 * instances wait on the same lock rather than skip it, then find nothing left. It goes in
 * address-order pages and touches only rows cached, with no ASN, before the ASN database file
 * was written (a later lookup already asked it), so a restart costs one empty query and a new
 * image re-asks only the addresses its database didn't know. About 20 s for 600k addresses, once, on the upgrade.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class GeoOwnerBackfill implements org.springframework.beans.factory.SmartInitializingSingleton {

  static final int PAGE = 2_000;

  private final GeoIpService geo;
  private final IpGeoInfoRepository cache;
  private final ClusterLock clusterLock;

  @Override
  public void afterSingletonsInstantiated() {
    onStartup();
  }

  void onStartup() {
    if (!geo.hasOwnerDatabase()) return;
    try {
      clusterLock.runExclusively("geo-owner-backfill", this::run);
    } catch (Exception e) {
      log.warn("Owner backfill skipped: {}", e.getMessage());
    }
  }

  /** Fills every page; how many addresses got an owner. */
  int run() {
    int filled = 0;
    String after = null;
    java.time.LocalDateTime since = geo.ownerDatabaseSince();
    if (since == null) return 0;
    try {
      while (true) {
        List<String> ips = cache.findOfflineWithoutOwner(after, since, PAGE);
        if (ips.isEmpty()) break;
        List<String[]> rows = new ArrayList<>(ips.size());
        for (String ip : ips) {
          String[] owner = geo.ownerOf(ip);
          if (owner != null) rows.add(new String[] {ip, owner[0], owner[1]});
        }
        cache.setOwners(rows);
        filled += rows.size();
        after = ips.get(ips.size() - 1);
      }
      if (filled > 0) log.info("Filled in the owner (ASN, org) of {} cached addresses", filled);
    } catch (Exception e) {
      log.warn("Owner backfill stopped after {} addresses: {}", filled, e.getMessage());
    }
    return filled;
  }
}
