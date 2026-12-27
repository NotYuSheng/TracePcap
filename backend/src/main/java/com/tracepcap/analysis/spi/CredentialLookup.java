package com.tracepcap.analysis.spi;

import com.tracepcap.common.db.CaptureSpread;
import com.tracepcap.common.dto.PagedResponse;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * The credentials a capture sent in the clear (#1528). A listing never carries a secret, only a
 * mask of fixed length (so not even its length leaks); {@link #secret} reads one, and its caller
 * gates and audits that.
 */
public interface CredentialLookup {

  /** The mask every listed secret shows. */
  String MASK = "••••••••";

  /**
   * One credential, its secret masked.
   *
   * @param outcome ACCEPTED, REFUSED, or UNKNOWN when the capture has no answer (always UNKNOWN for a hash)
   * @param anonymous an anonymous FTP / POP3 login (its "password" is usually an email address)
   * @param count how many times this same credential was sent
   * @param secretKind "password" (a cleartext login) or "hash" (a password hash to crack)
   * @param hashType for a hash, its name (NetNTLMv2); null for a password
   * @param hashcatMode for a hash, the hashcat mode to crack it with; null for a password
   * @param salted for a hash, whether it's salted
   */
  record Credential(
      long id, String protocol, String mechanism, String clientIp, int clientPort, String serverIp, int serverPort,
      String target, String username, String maskedSecret, String outcome, boolean anonymous, long firstFrame,
      Instant firstSeen, int count, String secretKind, String hashType, Integer hashcatMode, boolean salted) {}

  /**
   * A page of the capture's credentials, those that worked first.
   *
   * @param query a case-insensitive part of the user name, protocol, an address or the target;
   *     never the secret, so the search can't be used to test guesses
   */
  PagedResponse<Credential> credentials(UUID fileId, String query, int page, int pageSize);

  /**
   * The capture's credentials most severe first, for the knowledge board (#1665): logins that
   * worked and password hashes, then refused or unanswered ones, anonymous last. Secrets masked.
   */
  PagedResponse<Credential> mostSevere(UUID fileId, int limit);

  /** One credential with its secret: empty when the capture has no such credential. */
  Optional<Revealed> secret(UUID fileId, long credentialId);

  /** A revealed secret, with who it belongs to, for the audit entry. */
  record Revealed(String protocol, String username, String serverIp, int serverPort, String secret) {}

  long count(UUID fileId);

  /**
   * One login across a monitored network's captures (#1536): every credential with the same
   * protocol, server, user and kind, merged. Never a secret: {@code distinctSecrets} says only how
   * many different ones were sent (a password that changed, or several guesses).
   *
   * @param outcome the best seen: ACCEPTED if any capture's login worked, else REFUSED, else UNKNOWN
   * @param clients up to 5 of the clients that sent it, of {@code clientCount}
   * @param sent how many times it was sent, across the captures
   */
  record CredentialGroup(
      String protocol, List<String> mechanisms, String serverIp, int serverPort, String username,
      String secretKind, String hashType, Integer hashcatMode, String outcome, boolean anonymous,
      long distinctSecrets, long sent, List<String> clients, long clientCount, Instant firstSeen) {}

  /** A login and where it was seen across the captures. */
  record NetworkCredential(CredentialGroup credential, CaptureSpread spread) {}

  /**
   * Every login across several captures (a network's snapshots, oldest first), working ones
   * first, then newest. Searched like {@link #credentials}: never by the secret.
   */
  PagedResponse<NetworkCredential> credentialsAcross(
      List<UUID> fileIds, String query, boolean newInLatest, int page, int pageSize);

  /** How many logins across the captures, and how many first seen in the last one. */
  record NetworkCounts(long credentials, long newCredentials) {}

  NetworkCounts countsAcross(List<UUID> fileIds);

  /** Which login: the key {@link CredentialGroup} merges on. */
  record LoginKey(String protocol, String serverIp, int serverPort, String username, String secretKind) {}

  /** One stored credential of a login, in one capture: what a reveal reads (and audits) one by one. */
  record Occurrence(UUID fileId, long credentialId, String outcome, int count, Instant firstSeen) {}

  /** Every stored credential of one login across the captures, oldest capture first. */
  List<Occurrence> occurrences(List<UUID> fileIds, LoginKey login);
}
