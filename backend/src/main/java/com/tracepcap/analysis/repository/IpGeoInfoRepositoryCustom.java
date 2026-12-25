package com.tracepcap.analysis.repository;

import com.tracepcap.analysis.entity.IpGeoInfoEntity;
import java.util.Collection;

/** Cache writes that bypass the persistence context. */
public interface IpGeoInfoRepositoryCustom {

  /**
   * Inserts or refreshes these cache entries as one JDBC batch, in a transaction of its own. Upsert, not insert: two analyses can
   * look up the same external IP at once, and a plain insert from the second violated the primary
   * key and, being inside the analysis transaction, aborted that whole analysis. Batched, and
   * outside the session: one modifying query per address flushed the session each time, and a
   * scan capture's 200k addresses took ten minutes.
   */
  void upsertAll(Collection<IpGeoInfoEntity> entries);

  /**
   * Up to {@code limit} addresses the offline database cached with no ASN before {@code
   * cachedBefore} (when the ASN database arrived: later lookups already asked it), after
   * {@code afterIp} in address-string order (null from the start): keyset pages for the owner
   * backfill (#295).
   */
  java.util.List<String> findOfflineWithoutOwner(
      String afterIp, java.time.LocalDateTime cachedBefore, int limit);

  /** Sets each {ip, asn, org} row's owner where it still has none, as one batch. */
  void setOwners(java.util.List<String[]> rows);
}
