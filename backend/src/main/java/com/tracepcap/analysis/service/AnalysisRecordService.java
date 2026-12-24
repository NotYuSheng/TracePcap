package com.tracepcap.analysis.service;

import com.tracepcap.analysis.entity.AnalysisResultEntity;
import com.tracepcap.analysis.repository.AnalysisResultRepository;
import com.tracepcap.file.entity.FileEntity;
import com.tracepcap.file.repository.FileRepository;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Manages analysis result record lifecycle in independent transactions so that status changes
 * (IN_PROGRESS, FAILED) are immediately visible to other transactions — even while the main
 * analysis transaction is still open.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AnalysisRecordService {

  private final AnalysisResultRepository analysisResultRepository;
  private final FileRepository fileRepository;

  /**
   * Creates and immediately commits an IN_PROGRESS analysis record. Uses REQUIRES_NEW so the insert
   * is visible to polling queries before the long-running analysis transaction completes.
   */
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public AnalysisResultEntity createInProgress(FileEntity file) {
    AnalysisResultEntity analysis =
        AnalysisResultEntity.builder()
            .file(file)
            .status(AnalysisResultEntity.AnalysisStatus.IN_PROGRESS)
            .build();
    return analysisResultRepository.save(analysis);
  }

  /**
   * File extraction runs in memory after the analysis commits (#1372), so after a restart none is
   * still running: say so, rather than leave the Files tab waiting.
   */
  @org.springframework.context.event.EventListener(org.springframework.boot.context.event.ApplicationReadyEvent.class)
  public void failInterruptedExtractions() {
    java.time.LocalDateTime bootedAt =
        com.tracepcap.common.time.ServerTime.ofEpochMilli(
            java.lang.management.ManagementFactory.getRuntimeMXBean().getStartTime());
    java.util.Set<java.util.UUID> alive = instances != null ? instances.alive() : java.util.Set.of();
    int n =
        fileRepository.failRunningExtractions(
            "Interrupted by a restart. Re-run the analysis to extract files.", bootedAt,
            alive.isEmpty() ? java.util.Set.of(new java.util.UUID(0, 0)) : alive);
    if (n > 0) log.warn("{} file extraction(s) were interrupted by a restart", n);
  }

  /**
   * Another instance can stop while this one runs on (#1391): its extractions are found here, on
   * one instance, rather than only when something restarts.
   */
  @org.springframework.scheduling.annotation.Scheduled(fixedDelay = 120_000, initialDelay = 120_000)
  public void failOrphanedExtractions() {
    if (clusterLock != null) clusterLock.runAlone("orphaned-extractions", this::failInterruptedExtractions);
  }

  private com.tracepcap.common.db.InstanceRegistry instances;
  private com.tracepcap.common.db.ClusterLock clusterLock;

  @org.springframework.beans.factory.annotation.Autowired(required = false)
  void setInstances(com.tracepcap.common.db.InstanceRegistry instances, com.tracepcap.common.db.ClusterLock clusterLock) {
    this.instances = instances;
    this.clusterLock = clusterLock;
  }

  /**
   * Records how file extraction ended (#1372), in its own transaction: called after the
   * extraction's transaction rolled back.
   */
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public void markExtraction(UUID fileId, String status, String error) {
    fileRepository.setExtractionStatus(fileId, status, error);
  }

  /**
   * Marks both the analysis record and its parent file as FAILED and immediately commits. Uses
   * REQUIRES_NEW so the update persists even when called from a catch block where the outer
   * transaction is being rolled back.
   */
  /**
   * Clears the IN_PROGRESS record an interrupted analysis left (#1391): its work rolled back with
   * it, but the record would make a retry skip. A finished analysis is left alone. Whether one was
   * cleared.
   */
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public boolean resetInterrupted(UUID fileId) {
    return analysisResultRepository
        .findByFileId(fileId)
        .filter(a -> a.getStatus() == AnalysisResultEntity.AnalysisStatus.IN_PROGRESS)
        .map(a -> {
          analysisResultRepository.delete(a);
          return true;
        })
        .orElse(false);
  }

  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public void markFailed(UUID analysisId, UUID fileId, String errorMessage) {
    analysisResultRepository
        .findById(analysisId)
        .ifPresent(
            analysis -> {
              analysis.setStatus(AnalysisResultEntity.AnalysisStatus.FAILED);
              analysis.setErrorMessage(errorMessage != null ? errorMessage : "Unknown error");
              analysisResultRepository.save(analysis);
              log.info("Marked analysis {} as FAILED", analysisId);
            });
    markFileFailed(fileId);
  }

  /**
   * Reconciles a file that is stuck in PROCESSING (analysis never ran, or the worker was lost on a
   * crash/restart): flips the file to FAILED and ensures a FAILED analysis record exists so the
   * failure surfaces in the UI. Runs in its own committed transaction.
   */
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public void markStuckFileFailed(UUID fileId, String errorMessage) {
    String message = errorMessage != null ? errorMessage : "Analysis did not complete";
    analysisResultRepository
        .findByFileId(fileId)
        .ifPresentOrElse(
            analysis -> {
              // Leave already-completed analyses untouched; only recover in-flight/pending ones.
              // A long analysis can commit COMPLETED between the stuck-file query and this call —
              // don't clobber the file back to FAILED in that race.
              if (analysis.getStatus() != AnalysisResultEntity.AnalysisStatus.COMPLETED) {
                analysis.setStatus(AnalysisResultEntity.AnalysisStatus.FAILED);
                analysis.setErrorMessage(message);
                analysisResultRepository.save(analysis);
                markFileFailed(fileId);
              }
            },
            () ->
                fileRepository
                    .findById(fileId)
                    .ifPresent(
                        file -> {
                          analysisResultRepository.save(
                              AnalysisResultEntity.builder()
                                  .file(file)
                                  .status(AnalysisResultEntity.AnalysisStatus.FAILED)
                                  .errorMessage(message)
                                  .build());
                          markFileFailed(fileId);
                        }));
  }

  private void markFileFailed(UUID fileId) {
    fileRepository
        .findById(fileId)
        .ifPresent(
            file -> {
              file.setStatus(FileEntity.FileStatus.FAILED);
              fileRepository.save(file);
            });
  }
}
