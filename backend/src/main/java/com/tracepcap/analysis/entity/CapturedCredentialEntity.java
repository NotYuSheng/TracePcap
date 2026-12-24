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

/** A credential sent in the clear over a capture, and whether it worked (#1528). */
@Entity
@Table(name = "captured_credentials")
@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class CapturedCredentialEntity {

  @Id
  @GeneratedValue(strategy = GenerationType.IDENTITY)
  private Long id;

  @Column(name = "file_id", nullable = false)
  private UUID fileId;

  /** HTTP, FTP, POP3, IMAP or SMTP. */
  @Column(nullable = false, length = 10)
  private String protocol;

  /** Basic, USER/PASS, LOGIN, AUTH LOGIN or AUTH PLAIN. */
  @Column(nullable = false, length = 20)
  private String mechanism;

  @Column(name = "client_ip", nullable = false, length = 45)
  private String clientIp;

  @Column(name = "client_port", nullable = false)
  private int clientPort;

  @Column(name = "server_ip", nullable = false, length = 45)
  private String serverIp;

  @Column(name = "server_port", nullable = false)
  private int serverPort;

  /** What it was for, when known (the HTTP Host). */
  @Column(length = 255)
  private String target;

  @Column(nullable = false, length = 255)
  private String username;

  /** The password as sent. Read only through the audited reveal. */
  @Column(nullable = false, columnDefinition = "text")
  private String secret;

  /** ACCEPTED, REFUSED or UNKNOWN. */
  @Column(nullable = false, length = 10)
  private String outcome;

  /** "password" (a cleartext login) or "hash" (a password hash to crack). */
  @Column(name = "secret_kind", nullable = false, length = 10)
  private String secretKind;

  /** For a hash, its name: NetNTLMv1, NetNTLMv2. Null for a cleartext password. */
  @Column(name = "hash_type", length = 40)
  private String hashType;

  /** For a hash, the hashcat mode to crack it with (5500, 5600). Null for a cleartext password. */
  @Column(name = "hashcat_mode")
  private Integer hashcatMode;

  /** For a hash, whether it's salted (NetNTLM hashes are, by the server's challenge). */
  @Column(nullable = false)
  private boolean salted;

  @Column(nullable = false)
  private boolean anonymous;

  @Column(name = "first_frame", nullable = false)
  private long firstFrame;

  @Column(name = "first_seen")
  private LocalDateTime firstSeen;

  /** How many times this same credential was sent. */
  @Column(nullable = false)
  private int seen;
}
