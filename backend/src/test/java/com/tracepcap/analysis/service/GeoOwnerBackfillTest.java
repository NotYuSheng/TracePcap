package com.tracepcap.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.tracepcap.analysis.repository.IpGeoInfoRepository;
import com.tracepcap.common.db.ClusterLock;
import java.time.LocalDateTime;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

class GeoOwnerBackfillTest {

  private static final LocalDateTime SINCE = LocalDateTime.of(2026, 12, 25, 3, 18);

  private final GeoIpService geo = mock(GeoIpService.class);
  private final IpGeoInfoRepository cache = mock(IpGeoInfoRepository.class);
  private final ClusterLock lock = mock(ClusterLock.class);
  private final GeoOwnerBackfill backfill = new GeoOwnerBackfill(geo, cache, lock);

  @Test
  @SuppressWarnings("unchecked")
  void fillsEachPage_ofRowsCachedBeforeTheAsnDatabase_andMovesPastUnknownAddresses() {
    when(geo.ownerDatabaseSince()).thenReturn(SINCE);
    when(cache.findOfflineWithoutOwner(isNull(), eq(SINCE), anyInt())).thenReturn(List.of("1.1.1.1", "9.9.9.9"));
    when(cache.findOfflineWithoutOwner(eq("9.9.9.9"), eq(SINCE), anyInt())).thenReturn(List.of());
    when(geo.ownerOf("1.1.1.1")).thenReturn(new String[] {"AS13335", "Cloudflare, Inc."});
    when(geo.ownerOf("9.9.9.9")).thenReturn(null);

    assertThat(backfill.run()).isEqualTo(1);

    ArgumentCaptor<List<String[]>> rows = ArgumentCaptor.forClass(List.class);
    verify(cache).setOwners(rows.capture());
    assertThat(rows.getValue()).singleElement()
        .satisfies(r -> assertThat(r).containsExactly("1.1.1.1", "AS13335", "Cloudflare, Inc."));
  }

  @Test
  void withoutTheAsnDatabase_startupDoesNothing() throws Exception {
    when(geo.hasOwnerDatabase()).thenReturn(false);
    backfill.afterSingletonsInstantiated();
    verify(lock, never()).runExclusively(anyString(), any());
    verify(cache, never()).findOfflineWithoutOwner(any(), any(), anyInt());
    verify(cache, never()).setOwners(anyList());
  }

  @Test
  void startup_waitsOnTheLock_soNoInstanceServesAHalfFilledCache() throws Exception {
    // runExclusively blocks until another instance's run is done; runAlone would skip and serve.
    when(geo.hasOwnerDatabase()).thenReturn(true);
    backfill.afterSingletonsInstantiated();
    verify(lock).runExclusively(eq("geo-owner-backfill"), any());
  }
}
