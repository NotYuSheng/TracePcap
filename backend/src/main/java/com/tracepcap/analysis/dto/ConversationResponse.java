package com.tracepcap.analysis.dto;

import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class ConversationResponse {

  /** Geolocation info for a single IP endpoint. Null for private/unresolved IPs. */
  @Data
  @Builder
  @NoArgsConstructor
  @AllArgsConstructor
  public static class GeoInfo {
    private String country;
    private String countryCode;
    private String asn;
    private String org;
    /**
     * What kind of org owns the address (#295): VPN, CDN, HOSTING, ISP, EDUCATION or GOVERNMENT,
     * read from its name by {@code OrgKind}; null when the name doesn't say.
     */
    private String orgKind;
    private String geoSource;
  }

  private UUID conversationId;
  private String srcIp;
  private Integer srcPort;
  private String dstIp;
  private Integer dstPort;

  /**
   * The endpoint that opened the connection — sent SYN without ACK (#496).
   *
   * <p>Not {@code srcIp}, which is only "whichever endpoint sorted first" once A→B and B→A are
   * normalised into one conversation. Null means <em>unknown</em> (no handshake, or the capture
   * joined mid-flow), never "nobody initiated" — and must not be inferred from port numbers.
   */
  private String initiatorIp;

  /** Each side's MAC (#462): the machine, or for outside traffic the site's router. */
  private String srcMac;

  private String dstMac;

  /** How the TCP connection went (#1233): ANSWERED, NO_ANSWER, REJECTED; null when unknown. */
  private String connectionOutcome;

  private Integer initiatorPort;

  private String protocol;
  private String appName;
  private String tsharkProtocol;
  /** 802.1Q VLAN of its frames (#464); null when untagged. */
  private Integer vlanId;
  /** IP fragments its packets arrived in (#345); null when none. */
  private Integer fragmentedPackets;
  private String category;
  private String hostname;
  private String ja3Client;
  private String ja3Server;
  /** JA4 client fingerprint, from nDPI (#599). */
  private String ja4Client;
  /** Negotiated TLS version, from Suricata (#599). */
  private String tlsVersion;

  /** The server certificate's detail and checks (#1235); null when the certificate wasn't seen. */
  private TlsCertificateDto tlsCertificate;
  private String tlsIssuer;
  private String tlsSubject;
  private LocalDateTime tlsNotBefore;
  private LocalDateTime tlsNotAfter;
  private List<String> flowRisks;
  private List<String> customSignatures;
  private List<String> suricataAlerts;
  private List<String> httpUserAgents;
  private List<String> detectedFileTypes;
  private Long packetCount;
  private Long totalBytes;

  /**
   * Bytes sent from {@code srcIp} to {@code dstIp} and back (#1260); null for conversations
   * analysed before they were measured. Together they make up {@code totalBytes}.
   */
  /** Packets sent by the source and by the destination (#427); null on captures analysed before. */
  private Long packetsSrcToDst;
  private Long packetsDstToSrc;
  private Long bytesSrcToDst;

  private Long bytesDstToSrc;
  private LocalDateTime startTime;
  private LocalDateTime endTime;
  private Long durationMs;
  private GeoInfo srcGeo;
  private GeoInfo dstGeo;

  /**
   * Who was logged in on each endpoint when this conversation started (#812 follow-up). Null when
   * no Windows login had been seen on that host by then. With several accounts, {@code username}
   * is null and {@code accountCount} says how many: the host's timeline has the detail.
   */
  private AccountAtTime srcAccount;
  private AccountAtTime dstAccount;

  /**
   * Fills {@link #srcAccount} / {@link #dstAccount} from the conversation's start time, using
   * logins loaded once for the whole page. Returns this, for use in a stream.
   */
  public ConversationResponse withAccountsFrom(
      com.tracepcap.analysis.spi.WindowsLogonLookup.AccountsAtTime accounts) {
    this.srcAccount = AccountAtTime.of(accounts.at(srcIp, startTime));
    this.dstAccount = AccountAtTime.of(accounts.at(dstIp, startTime));
    return this;
  }

  @Data
  @Builder
  @NoArgsConstructor
  @AllArgsConstructor
  public static class AccountAtTime {
    private String username;
    private int accountCount;
    /** When that account was first seen logging in (a login, not a session start-to-end). */
    private LocalDateTime firstLoginAt;

    static AccountAtTime of(com.tracepcap.analysis.spi.WindowsLogonLookup.UserAtTime u) {
      return u == null ? null : new AccountAtTime(u.username(), u.accountCount(), u.firstLoginAt());
    }
  }
}
