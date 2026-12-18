package com.tracepcap.monitor.entity;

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

@Entity
@Table(name = "networks")
@Getter
@Setter
@ToString
@EqualsAndHashCode(onlyExplicitlyIncluded = true)
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class NetworkEntity {

  @EqualsAndHashCode.Include
  @Id
  @GeneratedValue(strategy = GenerationType.UUID)
  private UUID id;

  @Column(nullable = false, length = 255)
  private String name;

  @Column(columnDefinition = "TEXT")
  private String description;

  /** Bumped by each person's save, not background work: a stale save is refused (#444). */
  @Column(name = "edit_version", nullable = false)
  private long editVersion;

  /** SNAPSHOTS | DAYS: see NetworkSettingsDto (#488). Default SNAPSHOTS, 1 = today's behaviour. */
  @Builder.Default
  @Column(name = "inactivity_mode", nullable = false, length = 10)
  private String inactivityMode = "SNAPSHOTS";

  @Builder.Default
  @Column(name = "inactivity_threshold", nullable = false)
  private int inactivityThreshold = 1;

  /** A host's traffic this many times its usual is a VOLUME_SPIKE (#429). */
  @Builder.Default
  @Column(name = "volume_spike_ratio", nullable = false)
  private double volumeSpikeRatio = 5;

  /** …when it also moved at least this many bytes. */
  @Builder.Default
  @Column(name = "volume_spike_min_bytes", nullable = false)
  private long volumeSpikeMinBytes = 1_048_576;

  @CreationTimestamp
  @Column(name = "created_at", nullable = false, updatable = false)
  private LocalDateTime createdAt;

  @UpdateTimestamp
  @Column(name = "updated_at", nullable = false)
  private LocalDateTime updatedAt;
}
