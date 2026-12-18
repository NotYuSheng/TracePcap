package com.tracepcap.monitor.entity;

import jakarta.persistence.*;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.UUID;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import lombok.ToString;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

@Entity
@Table(name = "network_change_events")
@Getter
@Setter
@ToString
@EqualsAndHashCode(onlyExplicitlyIncluded = true)
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class NetworkChangeEventEntity {

  @EqualsAndHashCode.Include
  @Id
  @GeneratedValue(strategy = GenerationType.UUID)
  private UUID id;

  @ToString.Exclude
  @ManyToOne(fetch = FetchType.LAZY)
  @JoinColumn(name = "network_id", nullable = false)
  private NetworkEntity network;

  /** Null when comparing the first snapshot against a manual baseline. */
  @ToString.Exclude
  @ManyToOne(fetch = FetchType.LAZY)
  @JoinColumn(name = "from_snapshot_id")
  private NetworkSnapshotEntity fromSnapshot;

  @ToString.Exclude
  @ManyToOne(fetch = FetchType.LAZY)
  @JoinColumn(name = "to_snapshot_id", nullable = false)
  private NetworkSnapshotEntity toSnapshot;

  @Enumerated(EnumType.STRING)
  @Column(name = "change_type", nullable = false, length = 50)
  private ChangeType changeType;

  @Enumerated(EnumType.STRING)
  @Column(name = "entity_type", nullable = false, length = 50)
  private EntityType entityType;

  @Column(name = "entity_key", nullable = false, length = 255)
  private String entityKey;

  @JdbcTypeCode(SqlTypes.JSON)
  @Column(name = "old_value", columnDefinition = "jsonb")
  private Map<String, Object> oldValue;

  @JdbcTypeCode(SqlTypes.JSON)
  @Column(name = "new_value", columnDefinition = "jsonb")
  private Map<String, Object> newValue;

  @Enumerated(EnumType.STRING)
  @Column(nullable = false, length = 20)
  private Severity severity;

  @Column(name = "detected_at", nullable = false)
  private LocalDateTime detectedAt;

  @Builder.Default
  @Column(nullable = false)
  private boolean reviewed = false;

  @Column(columnDefinition = "text")
  private String notes;

  /** Bumped by each person's save, not background work: a stale save is refused (#444). */
  @Column(name = "edit_version", nullable = false)
  private long editVersion;

  public enum ChangeType {
    MAC_ADDED,
    MAC_REMOVED,
    IP_MAC_DRIFT,
    ASN_CHANGE,
    GATEWAY_CHANGE,
    PROTOCOL_ADDED,
    PROTOCOL_REMOVED,
    APP_ADDED,
    APP_REMOVED,
    VPN_DRIFT,
    SECURITY_ALERT_ADDED,
    SECURITY_ALERT_REMOVED,
    LABEL_STALE,
    /** A baselined entity the operator declared should be present is absent from this snapshot. */
    BASELINE_MISSING,
    /** A baselined entity is present but bound to a different value than declared. */
    BASELINE_MISMATCH,
    /** An ATT&CK technique no earlier snapshot of the network showed (#1482). */
    ATTACK_TECHNIQUE_NEW,
    /** A device (same MAC) whose TCP handshakes now fingerprint as another OS family (#1487). */
    OS_CHANGED,
    /** A VLAN's spanning-tree root bridge isn't the one the previous capture showed (#1463). */
    STP_ROOT_CHANGED,
    /** A host sending OSPF or EIGRP hellos that the previous capture's hellos didn't include (#1463). */
    NEW_ROUTER,
    /**
     * An artifact new to the network that's worth a look on its own (#1536): a malicious file, a
     * login that worked in the clear, an unanswered name, a changed certificate.
     */
    ARTIFACT_NEW,
    /** How many of one kind of artifact were new to the network in this capture (#1536). */
    ARTIFACTS_NEW,
    /** A host moved far more than its usual, against the median of its earlier captures (#429). */
    VOLUME_SPIKE
  }

  public enum EntityType {
    DEVICE,
    IP_MAC_BINDING,
    ISP,
    PROTOCOL,
    APP,
    SECURITY,
    NODE_ROLE,
    /** A MITRE ATT&CK technique, keyed by its id (#1482). */
    ATTACK_TECHNIQUE,
    /** The network's own infrastructure: its spanning-tree root, its routers (#1463). */
    INFRASTRUCTURE,
    /** Something a capture revealed: a file, a login, a name, a certificate (#1536). */
    ARTIFACT,
    /** A host's traffic volume, keyed by its address (#429). */
    TRAFFIC
  }

  public enum Severity {
    INFO,
    WARNING,
    CRITICAL
  }
}
