package com.tracepcap.analysis.service;

import com.tracepcap.analysis.repository.IpGeoInfoRepository;
import com.tracepcap.common.db.ClusterLock;
import java.util.ArrayList;
import java.util.List;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

/**
 * Fills in the owner (ASN and org) of addresses the offline database cached before it could
 * read one (#295). Until the ASN database was bundled, every offline lookup cached a country and
 * no owner; the views that read the cache directly (where the traffic goes, the host panel, the
 * knowledge board) would have shown them as unknown until each capture was analysed again.
 *
 * <p>Local only: it reads the bundled ASN database, never the network. It runs once at startup
 * on one instance, in address-order pages, and touches only rows that still have no ASN, so a
 * restart after it has finished finds nothing to do.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class GeoOwnerBackfill {

  static final int PAGE = 2_000;

  private final GeoIpService geo;
  private final IpGeoInfoRepository cache;
  private final ClusterLock clusterLock;

  @EventListener(ApplicationReadyEvent.class)
  public void onStartup() {
    if (!geo.hasOwnerDatabase()) return;
    Thread.ofVirtual()
        .name("geo-owner-backfill")
        .start(() -> clusterLock.runAlone("geo-owner-backfill", this::run));
  }

  /** Fills every page; how many addresses got an owner. */
  int run() {
    int filled = 0;
    String after = null;
    try {
      while (true) {
        List<String> ips = cache.findOfflineWithoutOwner(after, PAGE);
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
