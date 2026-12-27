package com.tracepcap.insights.entity;

import com.tracepcap.monitor.entity.NetworkEntity;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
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
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/**
 * A network's story over a range of its captures (the Monitor Story tab): the same story format as
 * Analysis mode's, of how the network changed from one capture to another.
 */
@Entity
@Table(name = "network_stories")
@Getter
@Setter
@ToString
@EqualsAndHashCode(onlyExplicitlyIncluded = true)
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class NetworkStoryEntity {

  @EqualsAndHashCode.Include
  @Id
  @GeneratedValue(strategy = GenerationType.UUID)
  private UUID id;

  @ToString.Exclude
  @ManyToOne(fetch = FetchType.LAZY)
  @JoinColumn(name = "network_id", nullable = false)
  private NetworkEntity network;

  /** The range's first capture; null once that capture is removed. */
  @Column(name = "from_snapshot_id")
  private UUID fromSnapshotId;

  /** The range's last capture; null once that capture is removed. */
  @Column(name = "to_snapshot_id")
  private UUID toSnapshotId;

  /** How many captures the range held when the story was written. */
  @Column(name = "snapshot_count", nullable = false)
  private int snapshotCount;

  @CreationTimestamp
  @Column(name = "generated_at", nullable = false, updatable = false)
  private LocalDateTime generatedAt;

  @Column(name = "model_used", length = 100)
  private String modelUsed;

  @Builder.Default
  @Column(nullable = false, length = 20)
  private String status = "COMPLETED";

  @JdbcTypeCode(SqlTypes.JSON)
  @Column(columnDefinition = "jsonb")
  private String content;

  @Column(name = "error_message", columnDefinition = "TEXT")
  private String errorMessage;

  @Column(name = "audience", length = 20)
  private String audience;

  @Column(name = "focus", length = 20)
  private String focus;
}
