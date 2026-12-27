package com.tracepcap.networkmap;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.LocalDateTime;
import java.util.UUID;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/** A named, saved copy of a capture's network map arrangement (#1685). */
@Entity
@Table(name = "network_map_arrangements")
@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class NetworkMapArrangementEntity {

  @Id
  @GeneratedValue(strategy = GenerationType.UUID)
  private UUID id;

  @Column(name = "file_id", nullable = false)
  private UUID fileId;

  @Column(nullable = false, length = 120)
  private String name;

  @JdbcTypeCode(SqlTypes.JSON)
  @Column(name = "edits", columnDefinition = "jsonb", nullable = false)
  private NetworkMapEdits edits;

  @Column(name = "saved_at", nullable = false)
  private LocalDateTime savedAt;

  @Column(name = "saved_by")
  private String savedBy;
}
