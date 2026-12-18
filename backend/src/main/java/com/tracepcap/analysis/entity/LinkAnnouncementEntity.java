package com.tracepcap.analysis.entity;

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

/**
 * One network device's LLDP or CDP announcements in one capture, placed on a host (#1459). See
 * {@code LinkAnnouncementResolverService}.
 */
@Entity
@Table(name = "link_announcements")
@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class LinkAnnouncementEntity {

  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @Column(name = "file_id", nullable = false)
  private UUID fileId;

  /** The host it was placed on; null when no host in the capture is it. */
  @Column(length = 45)
  private String ip;

  /** management-address | mac. */
  @Column(name = "matched_by", length = 20)
  private String matchedBy;

  /** LLDP | CDP. */
  @Column(nullable = false, length = 8)
  private String protocol;

  @Column(nullable = false, length = 17)
  private String mac;

  @Column(name = "chassis_id", length = 64)
  private String chassisId;

  @Column(name = "system_name", length = 255)
  private String systemName;

  @Column(columnDefinition = "TEXT")
  private String description;

  @Column(length = 255)
  private String platform;

  @Column(columnDefinition = "TEXT")
  private String software;

  @Column(name = "port_id", length = 255)
  private String portId;

  @Column(name = "port_description", length = 255)
  private String portDescription;

  /** Comma-joined. */
  @Column(name = "management_addresses", columnDefinition = "TEXT")
  private String managementAddresses;

  @Column(name = "native_vlan")
  private Integer nativeVlan;

  /** For STP (#1463): the root bridge the BPDUs name, priority/extension/MAC. Null otherwise. */
  @Column(name = "stp_root", length = 40)
  private String stpRoot;

  /** Comma-joined. */
  @Column(length = 255)
  private String capabilities;

  @Column(name = "first_seen")
  private LocalDateTime firstSeen;

  @Column(name = "last_seen")
  private LocalDateTime lastSeen;

  @Column(name = "seen_count", nullable = false)
  private int seenCount;
}
