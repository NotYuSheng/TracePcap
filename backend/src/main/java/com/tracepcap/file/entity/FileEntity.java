package com.tracepcap.file.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import java.util.UUID;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import lombok.ToString;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

/** Entity representing an uploaded PCAP file */
@Entity
@Table(name = "files")
@Getter
@Setter
@ToString
@EqualsAndHashCode(onlyExplicitlyIncluded = true)
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class FileEntity {

  @EqualsAndHashCode.Include @Id private UUID id;

  @Column(name = "file_name", nullable = false)
  private String fileName;

  @Column(name = "file_size", nullable = false)
  private Long fileSize;

  @Column(name = "minio_path", nullable = false, length = 512)
  private String minioPath;

  // Unique (V44 uq_files_file_hash): one stored capture per content hash. NULL is allowed, and repeatable.
  @Column(name = "file_hash", length = 64, unique = true)
  private String fileHash;

  @Builder.Default
  @Column(name = "source", nullable = false, length = 20)
  @Enumerated(EnumType.STRING)
  private FileSource source = FileSource.ANALYSIS;

  @Builder.Default
  @Column(name = "enable_ndpi", nullable = false)
  private boolean enableNdpi = true;

  @Builder.Default
  @Column(name = "enable_suricata", nullable = false)
  private boolean enableSuricata = true;

  @Builder.Default
  @Column(name = "enable_file_extraction", nullable = false)
  private boolean enableFileExtraction = true;

  public static final String STORY_QUEUED = "QUEUED";
  public static final String STORY_WRITING = "WRITING";
  public static final String STORY_READY = "READY";
  public static final String STORY_FAILED = "FAILED";

  /** Write the story in the background once analysis completes (an upload option). */
  @Builder.Default
  @Column(name = "generate_story", nullable = false)
  private boolean generateStory = false;

  /** How far the background story got: null when none was asked for, else one of STORY_*. */
  @Column(name = "story_status", length = 20)
  private String storyStatus;

  /**
   * Who uploaded it: the login's username, or "system" with login off. Null for captures uploaded
   * before this was recorded (V72), which only a role that may delete anyone's captures can delete.
   */
  @Column(name = "uploaded_by")
  private String uploadedBy;

  /** Opted out of the retention cleanup at upload: kept until someone deletes it. */
  @Builder.Default
  @Column(name = "keep_forever", nullable = false)
  private boolean keepForever = false;

  /**
   * When this capture is deleted, if someone extended it past the retention window; null means
   * the retention window applies. {@link #keepForever} wins over both.
   */
  @Column(name = "expires_at")
  private LocalDateTime expiresAt;

  /** Why the background story failed, when it did. */
  @Column(name = "story_error", columnDefinition = "text")
  private String storyError;

  /**
   * Comma-separated conversation IDs whose raw stream hit the per-stream match cap during
   * extraction (more embedded files may exist). Null/empty when the cap was never reached.
   */
  @Column(name = "extraction_match_limit_conv_ids", columnDefinition = "text")
  private String extractionMatchLimitConvIds;

  /** Total non-HTTP file-bearing streams that were not scanned because of the conversation cap. */
  @Builder.Default
  @Column(name = "extraction_conversation_limit_skipped_count", nullable = false)
  private int extractionConversationLimitSkippedCount = 0;

  /** Comma-separated (capped) conversation IDs of streams skipped by the conversation cap. */
  @Column(name = "extraction_conversation_limit_skipped_ids", columnDefinition = "text")
  private String extractionConversationLimitSkippedIds;

  /**
   * Where file extraction got to (#1372): RUNNING, DONE or FAILED; null when it's off. Extraction
   * runs after the analysis commits, so a capture can be COMPLETED with this still RUNNING.
   */
  @Column(name = "extraction_status", length = 20)
  private String extractionStatus;

  /** When extraction started, so a restart fails only the ones it cut short. */
  @Column(name = "extraction_started_at")
  private LocalDateTime extractionStartedAt;

  /** The backend instance extracting (#1391): recovery fails it only once that instance is gone. */
  @Column(name = "extraction_owner")
  private java.util.UUID extractionOwner;

  /** Why extraction failed, when {@link #extractionStatus} is FAILED. */
  @Column(name = "extraction_error", columnDefinition = "text")
  private String extractionError;

  public static final String EXTRACTION_RUNNING = "RUNNING";
  public static final String EXTRACTION_DONE = "DONE";
  public static final String EXTRACTION_FAILED = "FAILED";

  @Column(name = "uploaded_at", nullable = false)
  private LocalDateTime uploadedAt;

  /**
   * When this file's raw packets were pruned, or null while they are still stored (#394).
   *
   * <p>Packet retention runs on a shorter clock than file retention, so a file can outlive its own
   * frames: the conversations and analysis results remain, but packet-level drill-down is gone.
   * Distinguishes "pruned" from "this capture had no packets", which the UI must not conflate.
   */
  @Column(name = "packets_pruned_at")
  private LocalDateTime packetsPrunedAt;

  /** The capture this is a re-analysis of (#915 phase 3); null for an upload. */
  @Column(name = "derived_from")
  private UUID derivedFrom;

  /** A re-analysis version rather than an upload (#915 phase 3). */
  @Column(name = "is_version", nullable = false)
  @Builder.Default
  private boolean isVersion = false;

  @Column(name = "status", nullable = false, length = 50)
  @Enumerated(EnumType.STRING)
  private FileStatus status;

  @Column(name = "packet_count")
  private Integer packetCount;

  @Column(name = "total_bytes")
  private Long totalBytes;

  @Column(name = "duration")
  private Long duration;

  @Column(name = "start_time")
  private LocalDateTime startTime;

  @Column(name = "end_time")
  private LocalDateTime endTime;

  @CreationTimestamp
  @Column(name = "created_at", nullable = false, updatable = false)
  private LocalDateTime createdAt;

  @UpdateTimestamp
  @Column(name = "updated_at", nullable = false)
  private LocalDateTime updatedAt;

  /** Upload source — controls listing visibility and retention policy */
  public enum FileSource {
    ANALYSIS,
    MONITOR
  }

  /** File processing status */
  public enum FileStatus {
    UPLOADING,
    PROCESSING,
    COMPLETED,
    FAILED
  }
}
