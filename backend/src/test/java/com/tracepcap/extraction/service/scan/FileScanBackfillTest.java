package com.tracepcap.extraction.service.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

import com.tracepcap.extraction.entity.ExtractedFileEntity;
import com.tracepcap.extraction.repository.ExtractedFileRepository;
import com.tracepcap.file.service.StorageService;
import java.io.ByteArrayInputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.Pageable;
import org.springframework.transaction.support.TransactionCallback;
import org.springframework.transaction.support.TransactionTemplate;

class FileScanBackfillTest {

  private final ExtractedFileRepository repo = mock(ExtractedFileRepository.class);
  private final StorageService storage = mock(StorageService.class);
  private final TransactionTemplate tx = mock(TransactionTemplate.class);

  @SuppressWarnings("unchecked")
  FileScanBackfillTest() {
    when(tx.execute(any())).thenAnswer(inv -> ((TransactionCallback<Object>) inv.getArgument(0)).doInTransaction(null));
  }

  private static FileScanner scanner(boolean enabled, ScanResult result, String fingerprint) {
    return new FileScanner() {
      @Override public String name() { return "stub"; }
      @Override public boolean enabled() { return enabled; }
      @Override public ScanResult scan(String sha256, byte[] data) { return result; }
      @Override public String fingerprint() { return fingerprint; }
    };
  }

  private static ExtractedFileEntity stored(String verdict) {
    ExtractedFileEntity e = ExtractedFileEntity.builder()
        .filename("invoice.exe").sha256("ab").minioPath("extracted/f/x/invoice.exe")
        .scanVerdict(verdict).build();
    e.setId(UUID.randomUUID());
    return e;
  }

  /** The repository hands out {@code rows} once, then nothing (they're scanned, or retried later). */
  private void pending(List<ExtractedFileEntity> rows) {
    List<ExtractedFileEntity> left = new ArrayList<>(rows);
    when(repo.findNotScannedWith(anyString(), any(UUID.class), any(Pageable.class))).thenAnswer(inv -> {
      List<ExtractedFileEntity> page = new ArrayList<>(left);
      left.clear();
      return page;
    });
  }

  private FileScanBackfill backfill(FileScanner scanner) {
    return new FileScanBackfill(repo, new FileScanService(List.of(scanner)), storage, tx);
  }

  @Test
  void aScannerThatCantNameItsSetup_meansWait_noRowsTouched() {
    var run = backfill(scanner(true, ScanResult.clean(), null)).sweep();
    assertThat(run).isEqualTo(FileScanBackfill.Run.NOTHING);
    verifyNoInteractions(repo, storage);
  }

  @Test
  void withNoScannerOn_oldVerdictsAreClearedInOneStatement() {
    when(repo.markAllScannedWith(FileScanService.NONE)).thenReturn(3);
    var run = backfill(scanner(false, ScanResult.clean(), "v1")).sweep();
    assertThat(run.cleared()).isEqualTo(3);
    verify(repo).markAllScannedWith(FileScanService.NONE);
    verifyNoInteractions(storage);
  }

  @Test
  void aFileFlaggedOnRescan_getsTheVerdictAndTheSignature() {
    ExtractedFileEntity e = stored(null);
    pending(List.of(e));
    when(storage.downloadFile(e.getMinioPath())).thenReturn(new ByteArrayInputStream(new byte[] {1, 2}));
    var fb = backfill(scanner(true, ScanResult.malicious("ClamAV: Win.Trojan.X"), "v1"));
    var run = fb.sweep();
    assertThat(run.rescanned()).isEqualTo(1);
    assertThat(run.malicious()).isEqualTo(1);
    assertThat(e.getScanVerdict()).isEqualTo(ScanResult.MALICIOUS);
    assertThat(e.getScanDetail()).isEqualTo("ClamAV: Win.Trojan.X");
    assertThat(e.getScannedWith()).hasSize(64);
    verify(repo).save(e);
  }

  @Test
  void aCleanRescan_clearsAStaleMaliciousVerdict() {
    // A hash taken off the list: the next setup's rescan says clean.
    ExtractedFileEntity e = stored(ScanResult.MALICIOUS);
    pending(List.of(e));
    when(storage.downloadFile(anyString())).thenReturn(new ByteArrayInputStream(new byte[] {1}));
    backfill(scanner(true, ScanResult.clean(), "v2")).sweep();
    assertThat(e.getScanVerdict()).isEqualTo(ScanResult.CLEAN);
  }

  @Test
  void aScannerOutage_keepsTheOldVerdict_andRetriesLater() {
    ExtractedFileEntity e = stored(ScanResult.MALICIOUS);
    pending(List.of(e));
    when(storage.downloadFile(anyString())).thenReturn(new ByteArrayInputStream(new byte[] {1}));
    var run = backfill(scanner(true, ScanResult.unknown(), "v1")).sweep();
    assertThat(run.retryLater()).isEqualTo(1);
    assertThat(e.getScanVerdict()).isEqualTo(ScanResult.MALICIOUS);
    assertThat(e.getScannedWith()).isNull();
    verify(repo, never()).save(any());
  }

  @Test
  void aStorageFailure_isRetriedLater() {
    ExtractedFileEntity e = stored(null);
    pending(List.of(e));
    when(storage.downloadFile(anyString())).thenThrow(new RuntimeException("minio down"));
    var run = backfill(scanner(true, ScanResult.clean(), "v1")).sweep();
    assertThat(run.retryLater()).isEqualTo(1);
    verify(repo, never()).save(any());
  }

  @Test
  void aFileWithNothingStored_isMarkedWithoutReadingStorage() {
    ExtractedFileEntity e = stored(null);
    e.setSkippedReason("exceeds_size_limit");
    e.setMinioPath(null);
    pending(List.of(e));
    var run = backfill(scanner(true, ScanResult.clean(), "v1")).sweep();
    assertThat(run.marked()).isEqualTo(1);
    assertThat(e.getScanVerdict()).isNull();
    assertThat(e.getScannedWith()).isNotNull();
    verifyNoInteractions(storage);
  }

  @Test
  void aScannerOutOfItsRateBudget_stopsTheRun_beforeReadingStorage() {
    pending(List.of(stored(null), stored(null)));
    FileScanner limited = new FileScanner() {
      @Override public String name() { return "virustotal"; }
      @Override public boolean enabled() { return true; }
      @Override public ScanResult scan(String sha256, byte[] data) { return ScanResult.clean(); }
      @Override public String fingerprint() { return "v1"; }
      @Override public boolean ready() { return false; }
    };
    var run = backfill(limited).sweep();
    assertThat(run.rescanned()).isZero();
    verifyNoInteractions(storage);
  }

  @Test
  void aRunStopsAtItsCap_andWalksTheKeysetForward() {
    List<ExtractedFileEntity> rows = new ArrayList<>();
    for (int i = 0; i < 5; i++) rows.add(stored(null));
    // Every page returns the same rows (a scanner that keeps failing leaves them pending), up to the
    // page size asked for, as the database would: the cap is what stops the run.
    when(repo.findNotScannedWith(anyString(), any(UUID.class), any(Pageable.class))).thenAnswer(inv -> {
      int size = ((Pageable) inv.getArgument(2)).getPageSize();
      return rows.subList(0, Math.min(size, rows.size()));
    });
    when(storage.downloadFile(anyString())).thenAnswer(inv -> new ByteArrayInputStream(new byte[] {1}));
    var fb = backfill(scanner(true, ScanResult.unknown(), "v1"));
    fb.batchSize = 5;
    fb.maxFilesPerRun = 12;
    var run = fb.sweep();
    assertThat(run.retryLater()).isEqualTo(12);
    // The second page asks for rows after the last one it saw.
    verify(repo, atLeastOnce()).findNotScannedWith(anyString(), eq(rows.get(4).getId()), any(Pageable.class));
  }
}
