package com.tracepcap.analysis.spi;

import com.tracepcap.common.dto.PagedResponse;
import java.time.Instant;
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

  /** One credential with its secret: empty when the capture has no such credential. */
  Optional<Revealed> secret(UUID fileId, long credentialId);

  /** A revealed secret, with who it belongs to, for the audit entry. */
  record Revealed(String protocol, String username, String serverIp, int serverPort, String secret) {}

  long count(UUID fileId);
}
