package com.tracepcap.analysis.spi;

import com.tracepcap.common.dto.PagedResponse;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/**
 * Capture-wide artifacts drawn from the conversations (#1528): the websites (server names) clients
 * reached, the server certificates seen, and the HTTP user agents. Each a page, searchable, the
 * most-seen first. The server of a conversation is the side that didn't open it.
 */
public interface ConversationArtifactLookup {

  /**
   * A server name (from SNI, the HTTP Host or a DNS answer) and the traffic to it.
   *
   * @param servers up to 5 of its server addresses, of {@code serverCount}
   * @param clients up to 5 of the clients that reached it, of {@code clientCount}
   * @param encrypted whether any of its conversations was TLS
   */
  record Website(
      String name, long conversations, long clientCount, long serverCount, long bytes, Instant firstSeen, Instant lastSeen,
      List<String> servers, List<String> clients, List<String> apps, boolean encrypted) {}

  /** One server certificate, and the servers that sent it (up to 5 of {@code serverCount}). */
  record Certificate(
      String subject, String issuer, Instant notBefore, Instant notAfter, List<String> sans, boolean selfSigned,
      String keyType, Integer keyBits, String signatureAlgorithm, List<String> servers, long serverCount,
      long conversations) {}

  /** One HTTP user agent: the conversations that sent it, and up to 5 of its clients. */
  record UserAgent(String userAgent, long conversations, long clientCount, List<String> clients) {}

  /** @param query a case-insensitive part of the name; null or blank for all */
  PagedResponse<Website> websites(UUID fileId, String query, int page, int pageSize);

  /** @param query a case-insensitive part of the subject, issuer or a name it covers */
  PagedResponse<Certificate> certificates(UUID fileId, String query, int page, int pageSize);

  PagedResponse<UserAgent> userAgents(UUID fileId, String query, int page, int pageSize);

  /**
   * Where an artifact was seen across a monitored network's captures (#1536), as positions in the
   * capture list given (oldest first): the first and last capture it appeared in, and in how many.
   */
  record Spread(int first, int last, int seenIn) {}

  record NetworkWebsite(Website website, Spread spread) {}

  record NetworkCertificate(Certificate certificate, Spread spread) {}

  record NetworkUserAgent(UserAgent userAgent, Spread spread) {}

  /**
   * The same artifacts across several captures at once, in one query each: a network's snapshots,
   * oldest first. Each row says where it was seen; {@code newInLatest} keeps only rows whose first
   * capture is the last one given. Newest first, then most seen.
   */
  PagedResponse<NetworkWebsite> websitesAcross(
      List<UUID> fileIds, String query, boolean newInLatest, int page, int pageSize);

  PagedResponse<NetworkCertificate> certificatesAcross(
      List<UUID> fileIds, String query, boolean newInLatest, int page, int pageSize);

  PagedResponse<NetworkUserAgent> userAgentsAcross(
      List<UUID> fileIds, String query, boolean newInLatest, int page, int pageSize);

  /** How many of each there are across the captures, and how many first appear in the last one. */
  record NetworkCounts(long websites, long newWebsites, long certificates, long newCertificates,
      long userAgents, long newUserAgents) {}

  NetworkCounts countsAcross(List<UUID> fileIds);

  /** How many of each there are, for the page's section list. */
  record Counts(long websites, long certificates, long userAgents) {}

  Counts counts(UUID fileId);
}
