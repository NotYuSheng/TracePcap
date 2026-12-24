package com.tracepcap.analysis.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import java.util.UUID;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

/** A host's passive OS guess on one side of its handshakes (#1487). */
@Entity
@Table(name = "host_os_fingerprints")
@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class HostOsFingerprintEntity {

  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @Column(name = "file_id", nullable = false)
  private UUID fileId;

  @Column(nullable = false, length = 45)
  private String ip;

  /** REQUEST (its SYNs, as a client) or RESPONSE (its SYN-ACKs, as a server). */
  @Column(nullable = false, length = 10)
  private String side;

  @Column(name = "os_name", nullable = false, length = 100)
  private String osName;

  @Column(name = "os_flavor", length = 100)
  private String osFlavor;

  /** win, unix, other, or ! for a tool. */
  @Column(name = "os_class", length = 10)
  private String osClass;

  @Column(nullable = false)
  private boolean generic;

  /** tracepcap or p0f: whose signature it matched. */
  @Column(nullable = false, length = 20)
  private String source;

  @Column(nullable = false)
  private int confidence;

  @Column(nullable = false)
  private boolean fuzzy;

  /** What its packets showed, in p0f's notation. */
  @Column(length = 255)
  private String signature;

  /** The signature it matched. */
  @Column(length = 255)
  private String matched;

  @Column(nullable = false)
  private int packets;
}
