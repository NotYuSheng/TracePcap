package com.tracepcap.knowledge.service;

import com.tracepcap.analysis.spi.ConversationLookup.ConversationFacts;
import com.tracepcap.analysis.spi.ConversationLookup.TlsFacts;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * What is wrong with a conversation's TLS (#1486): one definition, for the capture's TLS panel and
 * the story. Judged at the capture's own time, not today's, so a certificate that was valid when
 * the traffic was recorded isn't "expired" now.
 *
 * <p>From what is stored: the certificate's detail (#1235), the negotiated version (#599), and
 * nDPI's flow risks for what isn't (the cipher suite). No chain is checked against a root store:
 * only the server's leaf certificate is kept.
 */
public final class TlsHygiene {

  private TlsHygiene() {}

  /** One problem, most serious first. */
  public enum Kind {
    EXPIRED,
    NOT_YET_VALID,
    NAME_MISMATCH,
    SELF_SIGNED,
    OLD_PROTOCOL,
    WEAK_CIPHER,
    WEAK_KEY,
    WEAK_SIGNATURE
  }

  /** A problem and what shows it ("expired 2024-03-01, before the traffic"). */
  public record TlsProblem(Kind kind, String detail) {}

  /** SSL, or TLS before 1.2, as Suricata spells the version ("TLS 1.0", "SSLv3"). */
  private static final Pattern OLD_VERSION =
      Pattern.compile("(?i)^(SSL.*|TLS\\s*v?1(\\.[01])?|TLSV1(\\.[01])?)$");

  /** The conversation's TLS problems; empty when it has none, or no TLS. */
  public static List<TlsProblem> problems(ConversationFacts c) {
    TlsFacts tls = c.tls();
    List<TlsProblem> out = new ArrayList<>();
    if (tls == null) return out;
    List<String> risks = c.findings() == null || c.findings().flowRisks() == null ? List.of() : c.findings().flowRisks();
    if (expired(c)) {
      out.add(new TlsProblem(Kind.EXPIRED, "expired " + tls.tlsNotAfter().toLocalDate() + ", before the traffic"));
    } else if (tls.tlsNotAfter() == null && risks.contains("tls_certificate_expired")) {
      out.add(new TlsProblem(Kind.EXPIRED, "nDPI saw an expired certificate"));
    }
    LocalDateTime when = timeOf(c);
    if (when != null && tls.tlsNotBefore() != null && tls.tlsNotBefore().isAfter(when)) {
      out.add(new TlsProblem(Kind.NOT_YET_VALID, "not valid until " + tls.tlsNotBefore().toLocalDate()));
    }
    if (nameMismatch(c)) {
      out.add(new TlsProblem(Kind.NAME_MISMATCH, "its names don't cover " + tls.hostname()));
    }
    if (selfSigned(c)) {
      out.add(new TlsProblem(Kind.SELF_SIGNED, "issued by itself"));
    } else if (risks.contains("self_signed_certificate")) {
      out.add(new TlsProblem(Kind.SELF_SIGNED, "nDPI saw a self-signed certificate"));
    }
    String version = tls.tlsVersion() == null ? null : tls.tlsVersion().trim();
    if (version != null && OLD_VERSION.matcher(version).matches()) {
      out.add(new TlsProblem(Kind.OLD_PROTOCOL, version));
    } else if (risks.contains("obsolete_tls_version")) {
      out.add(new TlsProblem(Kind.OLD_PROTOCOL, "nDPI saw TLS 1.1 or older"));
    }
    if (risks.contains("weak_tls_cipher")) out.add(new TlsProblem(Kind.WEAK_CIPHER, "the server chose a weak cipher suite"));
    if (tls.cert() != null && tls.cert().weakKey()) {
      out.add(new TlsProblem(Kind.WEAK_KEY, tls.cert().keyType() + " " + tls.cert().keyBits() + "-bit"));
    }
    if (tls.cert() != null && tls.cert().weakSignature()) {
      out.add(new TlsProblem(Kind.WEAK_SIGNATURE, tls.cert().signatureAlgorithm()));
    }
    return out;
  }

  /**
   * Self-signed, from the certificate: verified when it was kept (#1235), else its subject is its
   * issuer. (The panel also takes nDPI's word when there's no certificate; the story doesn't.)
   */
  public static boolean selfSigned(ConversationFacts c) {
    TlsFacts tls = c.tls();
    if (tls == null) return false;
    if (tls.cert() != null) return tls.cert().selfSigned();
    return tls.tlsSubject() != null && tls.tlsIssuer() != null && tls.tlsSubject().equalsIgnoreCase(tls.tlsIssuer());
  }

  /** Expired before the traffic was recorded; never judged when the conversation's time isn't known. */
  public static boolean expired(ConversationFacts c) {
    LocalDateTime when = timeOf(c);
    return when != null && c.tls() != null && c.tls().tlsNotAfter() != null && c.tls().tlsNotAfter().isBefore(when);
  }

  /** When the traffic was recorded; null when not known (then no date is judged). */
  private static LocalDateTime timeOf(ConversationFacts c) {
    return c.flow() == null ? null : c.flow().startTime();
  }

  /** The certificate's names don't cover the server name the client asked for. */
  public static boolean nameMismatch(ConversationFacts c) {
    return c.tls() != null && c.tls().cert() != null
        && Boolean.FALSE.equals(c.tls().cert().covers(c.tls().hostname()));
  }

  /** How the kind reads in a list ("Expired certificate"). */
  public static String label(Kind k) {
    return switch (k) {
      case EXPIRED -> "Expired certificate";
      case NOT_YET_VALID -> "Certificate not yet valid";
      case NAME_MISMATCH -> "Name doesn't match";
      case SELF_SIGNED -> "Self-signed certificate";
      case OLD_PROTOCOL -> "Old protocol version";
      case WEAK_CIPHER -> "Weak cipher suite";
      case WEAK_KEY -> "Weak key";
      case WEAK_SIGNATURE -> "Weak signature";
    };
  }

}
