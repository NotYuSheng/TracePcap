package com.tracepcap.analysis.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.util.Map;
import java.util.UUID;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.type.SqlTypes;

/** What a host announced it is over one discovery protocol (#1458, #343, #1460). */
@Entity
@Table(name = "host_service_announcements")
@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class HostServiceAnnouncementEntity {

  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @Column(name = "file_id", nullable = false)
  private UUID fileId;

  @Column(nullable = false, length = 45)
  private String ip;

  /** mDNS, SSDP, WS-Discovery, NetBIOS, SNMP, OSPF or EIGRP. */
  @Column(nullable = false, length = 20)
  private String protocol;

  /**
   * Printer, Camera, Media device, Smart home, Phone or tablet, Computer, File sharing, Router,
   * Domain controller, Server, Network device, UPS; or null.
   */
  @Column(length = 40)
  private String kind;

  @Column(length = 120)
  private String model;

  @Column(length = 120)
  private String name;

  /** The service or device types it announced, comma-separated. */
  @Column(length = 2000)
  private String services;

  /** Its TXT keys, SSDP headers or ONVIF scopes. */
  @JdbcTypeCode(SqlTypes.JSON)
  @Column(columnDefinition = "jsonb")
  private Map<String, String> details;

  @Column(nullable = false)
  private int seen;
}
