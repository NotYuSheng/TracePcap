package com.tracepcap.story.service;

import com.tracepcap.common.aijob.AiJobService;
import com.tracepcap.file.entity.FileEntity;
import com.tracepcap.file.repository.FileRepository;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Service;

/**
 * Writes a capture's story in the background, as asked for at upload. It joins the same line as
 * every other AI job ({@link AiJobService}), so a batch of uploads writes its stories one after
 * another, and a story someone asks for on the Story tab waits its turn behind them.
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class AutoStoryWriter {

  /** The AI job kind for a story, whoever asked for it. */
  public static final String JOB_KIND = "STORY";

  private final StoryService storyService;
  private final FileRepository fileRepository;
  private final AiJobService jobs;

  /**
   * Jobs live in memory, so a restart drops a story that was waiting or being written. Once the
   * app is up, queue again every analysed capture whose upload-time story never finished.
   */
  @EventListener(ApplicationReadyEvent.class)
  public void resumeAfterRestart() {
    var unfinished =
        fileRepository.findByStatusAndStoryStatusIn(
            FileEntity.FileStatus.COMPLETED, List.of(FileEntity.STORY_QUEUED, FileEntity.STORY_WRITING));
    for (FileEntity f : unfinished) {
      // Still extracting: its story is queued when the analysis is announced, after that.
      if (FileEntity.EXTRACTION_RUNNING.equals(f.getExtractionStatus())) continue;
      // Waiting or being written on another instance (#1391): that one finishes it.
      if (jobs.list(JOB_KIND, f.getId()).stream()
          .anyMatch(j -> "WAITING".equals(j.getStatus()) || "RUNNING".equals(j.getStatus()))) {
        continue;
      }
      fileRepository.updateStoryStatus(f.getId(), FileEntity.STORY_QUEUED, null);
      write(f.getId());
    }
    if (!unfinished.isEmpty()) log.info("Queued {} background stories again after a restart", unfinished.size());
  }

  /**
   * A story whose instance stopped (#1391): its job lapses from the shared list within minutes,
   * and its capture is still QUEUED or WRITING. Queued again here, on one instance.
   */
  @org.springframework.scheduling.annotation.Scheduled(fixedDelay = 300_000, initialDelay = 300_000)
  public void resumeOrphaned() {
    if (clusterLock != null) clusterLock.runAlone("orphaned-stories", this::resumeAfterRestart);
  }

  private com.tracepcap.common.db.ClusterLock clusterLock;

  @org.springframework.beans.factory.annotation.Autowired(required = false)
  void setClusterLock(com.tracepcap.common.db.ClusterLock clusterLock) {
    this.clusterLock = clusterLock;
  }

  public void write(UUID fileId) {
    FileEntity file = fileRepository.findById(fileId).orElse(null);
    if (file == null) return;
    jobs.submit(JOB_KIND, fileId, file.getFileName(), "UPLOAD", () -> run(fileId));
  }

  private Object run(UUID fileId) {
    // The file may have been deleted while the story waited its turn.
    if (fileRepository.findById(fileId).isEmpty()) return null;
    fileRepository.updateStoryStatus(fileId, FileEntity.STORY_WRITING, null);
    try {
      Object story = storyService.generateStory(fileId, null);
      fileRepository.updateStoryStatus(fileId, FileEntity.STORY_READY, null);
      log.info("Background story written for file {}", fileId);
      return story;
    } catch (RuntimeException e) {
      log.warn("Background story failed for file {}: {}", fileId, e.getMessage());
      String reason = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
      fileRepository.updateStoryStatus(fileId, FileEntity.STORY_FAILED, reason);
      throw e;
    }
  }
}
