package com.tracepcap.monitor.entity;

import com.tracepcap.file.entity.FileEntity;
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

@Entity
@Table(name = "network_snapshots")
@Getter
@Setter
@ToString
@EqualsAndHashCode(onlyExplicitlyIncluded = true)
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class NetworkSnapshotEntity {

  @EqualsAndHashCode.Include
  @Id
  @GeneratedValue(strategy = GenerationType.UUID)
  private UUID id;

  @ToString.Exclude
  @ManyToOne(fetch = FetchType.LAZY)
  @JoinColumn(name = "network_id", nullable = false)
  private NetworkEntity network;

  @ToString.Exclude
  @ManyToOne(fetch = FetchType.LAZY)
  @JoinColumn(name = "file_id", nullable = false)
  private FileEntity file;

  @Column(name = "snapshot_order", nullable = false)
  private int snapshotOrder;

  @Builder.Default
  @Column(name = "is_baseline", nullable = false)
  private boolean isBaseline = false;

  @Column(name = "context")
  private String context;

  @Column(name = "notes")
  private String notes;

  /** Bumped by each person's save, not background work: a stale save is refused (#444). */
  @Column(name = "edit_version", nullable = false)
  private long editVersion;

  /**
   * The start time an analyst set by hand (#359), UTC; null = the capture's own. Read the start
   * through {@link #effectiveStartTime()}.
   */
  @Column(name = "start_time_override")
  private LocalDateTime startTimeOverride;

  /** When this capture starts: the analyst's time if set, else its first packet's. */
  public LocalDateTime effectiveStartTime() {
    if (startTimeOverride != null) return startTimeOverride;
    return file == null ? null : file.getStartTime();
  }

  /** When it ends: its last packet's, moved by as much as an override moved its start. */
  public LocalDateTime effectiveEndTime() {
    if (file == null || file.getEndTime() == null) return null;
    if (startTimeOverride == null || file.getStartTime() == null) return file.getEndTime();
    return file.getEndTime().plus(java.time.Duration.between(file.getStartTime(), startTimeOverride));
  }

  @CreationTimestamp
  @Column(name = "added_at", nullable = false, updatable = false)
  private LocalDateTime addedAt;
}
