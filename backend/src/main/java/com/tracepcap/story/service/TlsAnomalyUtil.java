package com.tracepcap.story.service;

import com.tracepcap.analysis.spi.ConversationLookup.ConversationFacts;
import java.util.Set;

/** Shared TLS anomaly detection logic used by StoryService and StoryAggregatesService. */
public final class TlsAnomalyUtil {

  static final Set<String> KNOWN_CA_KEYWORDS =
      Set.of(
          "let's encrypt",
          "digicert",
          "comodo",
          "sectigo",
          "globalsign",
          "godaddy",
          "entrust",
          "amazon",
          "microsoft",
          "google",
          "apple",
          "verisign",
          "thawte",
          "isrg",
          "zerossl");

  private TlsAnomalyUtil() {}

  public static boolean isKnownCa(String issuer) {
    if (issuer == null) return false;
    String lower = issuer.toLowerCase();
    return KNOWN_CA_KEYWORDS.stream().anyMatch(lower::contains);
  }

  /** Expired before the traffic was recorded (#1486: the capture's time, not today's). */
  public static boolean isExpired(ConversationFacts conv) {
    return com.tracepcap.knowledge.service.TlsHygiene.expired(conv);
  }

  /** Self-signed; see {@link com.tracepcap.knowledge.service.TlsHygiene#selfSigned}. */
  public static boolean isSelfSigned(ConversationFacts conv) {
    return com.tracepcap.knowledge.service.TlsHygiene.selfSigned(conv);
  }

  public static boolean isUnknownCa(ConversationFacts conv) {
    return conv.tls().tlsIssuer() != null && !isKnownCa(conv.tls().tlsIssuer());
  }

  /** A key too short to trust (#1235): RSA/DSA under 2048 bits, EC under 256. */
  public static boolean isWeakKey(ConversationFacts conv) {
    return conv.tls().cert() != null && conv.tls().cert().weakKey();
  }

  /** Signed with MD5 or SHA-1 (#1235). */
  public static boolean isWeakSignature(ConversationFacts conv) {
    return conv.tls().cert() != null && conv.tls().cert().weakSignature();
  }

  /**
   * The certificate's names don't cover the server name the client asked for (#1235): a
   * misconfiguration, interception, or a server pretending to be something it isn't.
   */
  public static boolean isNameMismatch(ConversationFacts conv) {
    return com.tracepcap.knowledge.service.TlsHygiene.nameMismatch(conv);
  }

  public static boolean isNoteworthy(ConversationFacts conv) {
    if (isExpired(conv)) return true;
    if (isWeakKey(conv) || isWeakSignature(conv) || isNameMismatch(conv)) return true;
    if (isSelfSigned(conv)) return true;
    if (isUnknownCa(conv)) return true;
    {
      for (String r : conv.findings().flowRisks()) {
        if (r.contains("tls") || r.contains("certificate") || r.contains("ssl")) return true;
      }
    }
    return false;
  }
}
