package com.tracepcap.signatures.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/** A custom detection rule (#925). See V50. */
@Entity
@Table(name = "detection_rules")
@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class DetectionRuleEntity {

  public enum Scope {
    GLOBAL,
    NETWORK,
    CAPTURE
  }

  @Id private UUID id;

  @Enumerated(EnumType.STRING)
  @Column(nullable = false, length = 20)
  private Scope scope;

  @Column(name = "network_id")
  private UUID networkId;

  @Column(name = "file_id")
  private UUID fileId;

  @Column(nullable = false, length = 200)
  private String name;

  private String description;

  @Column(nullable = false, length = 20)
  private String severity;

  @Column(nullable = false)
  private boolean enabled;

  /** The YAML {@code match} block: ip, cidr, srcPort, dstPort, ja3, hostname, app, protocol. */
  @JdbcTypeCode(SqlTypes.JSON)
  @Column(name = "match_criteria", columnDefinition = "jsonb", nullable = false)
  private Map<String, Object> matchCriteria;

  /** {@code [{ascii: ...} | {hex: ...}]} */
  @JdbcTypeCode(SqlTypes.JSON)
  @Column(name = "payload_contains", columnDefinition = "jsonb", nullable = false)
  private List<Map<String, Object>> payloadContains;

  /** {@code [{pattern: ..., case_insensitive: bool}]} */
  @JdbcTypeCode(SqlTypes.JSON)
  @Column(name = "payload_regex", columnDefinition = "jsonb", nullable = false)
  private List<Map<String, Object>> payloadRegex;

  @Column(name = "match_all", nullable = false)
  private boolean matchAll;

  /**
   * Classification hint (#926): matching hosts are probably this device type. A weighted vote in
   * device classification, not an override. Null for none.
   */
  @Column(name = "device_type", length = 100)
  private String deviceType;

  /** The hint's weight, 1 to 100; null means the default. */
  @Column(name = "device_type_weight")
  private Integer deviceTypeWeight;

  /** The protocol its matches are named (#358): replaces nDPI's application name; null for none. */
  @Column(name = "protocol_name", length = 50)
  private String protocolName;

  /** The MITRE ATT&CK tactic its matches show (#1481), e.g. TA0011; null for none. */
  @Column(name = "attack_tactic_id", length = 8)
  private String attackTacticId;

  /** The technique, under that tactic, e.g. T1071; null for the tactic alone. */
  @Column(name = "attack_technique_id", length = 12)
  private String attackTechniqueId;

  /** The rule this one was promoted from (#925 phase 3), if any. */
  @Column(name = "promoted_from")
  private UUID promotedFrom;

  /** Bumped on every edit, so matches can later be checked against the version they came from. */
  @Column(nullable = false)
  private int version;

  @Column(name = "created_at", nullable = false)
  private LocalDateTime createdAt;

  @Column(name = "created_by", nullable = false)
  private String createdBy;

  @Column(name = "updated_at", nullable = false)
  private LocalDateTime updatedAt;

  @Column(name = "updated_by", nullable = false)
  private String updatedBy;
}
