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
  public record Problem(Kind kind, String detail) {}

  /** SSL, or TLS before 1.2, as Suricata spells the version ("TLS 1.0", "SSLv3"). */
  private static final Pattern OLD_VERSION =
      Pattern.compile("(?i)^(SSL.*|TLS\\s*v?1(\\.[01])?|TLSV1(\\.[01])?)$");

  /** The conversation's TLS problems; empty when it has none, or no TLS. */
  public static List<Problem> problems(ConversationFacts c) {
    TlsFacts tls = c.tls();
    List<Problem> out = new ArrayList<>();
    if (tls == null) return out;
    List<String> risks = c.findings() == null || c.findings().flowRisks() == null ? List.of() : c.findings().flowRisks();
    LocalDateTime when = c.flow() != null && c.flow().startTime() != null ? c.flow().startTime() : LocalDateTime.now();

    if (tls.tlsNotAfter() != null && tls.tlsNotAfter().isBefore(when)) {
      out.add(new Problem(Kind.EXPIRED, "expired " + tls.tlsNotAfter().toLocalDate() + ", before the traffic"));
    } else if (tls.tlsNotAfter() == null && risks.contains("tls_certificate_expired")) {
      out.add(new Problem(Kind.EXPIRED, "nDPI saw an expired certificate"));
    }
    if (tls.tlsNotBefore() != null && tls.tlsNotBefore().isAfter(when)) {
      out.add(new Problem(Kind.NOT_YET_VALID, "not valid until " + tls.tlsNotBefore().toLocalDate()));
    }
    if (nameMismatch(c)) {
      out.add(new Problem(Kind.NAME_MISMATCH, "its names don't cover " + tls.hostname()));
    }
    if (selfSigned(c)) out.add(new Problem(Kind.SELF_SIGNED, "issued by itself"));
    String version = tls.tlsVersion() == null ? null : tls.tlsVersion().trim();
    if (version != null && OLD_VERSION.matcher(version).matches()) {
      out.add(new Problem(Kind.OLD_PROTOCOL, version));
    } else if (risks.contains("obsolete_tls_version")) {
      out.add(new Problem(Kind.OLD_PROTOCOL, "nDPI saw TLS 1.1 or older"));
    }
    if (risks.contains("weak_tls_cipher")) out.add(new Problem(Kind.WEAK_CIPHER, "the server chose a weak cipher suite"));
    if (tls.cert() != null && tls.cert().weakKey()) {
      out.add(new Problem(Kind.WEAK_KEY, tls.cert().keyType() + " " + tls.cert().keyBits() + "-bit"));
    }
    if (tls.cert() != null && tls.cert().weakSignature()) {
      out.add(new Problem(Kind.WEAK_SIGNATURE, tls.cert().signatureAlgorithm()));
    }
    return out;
  }

  /** Self-signed: verified when the certificate was kept, else its subject is its issuer, or nDPI says so. */
  public static boolean selfSigned(ConversationFacts c) {
    TlsFacts tls = c.tls();
    if (tls == null) return false;
    if (tls.cert() != null) return tls.cert().selfSigned();
    if (tls.tlsSubject() != null && tls.tlsIssuer() != null && tls.tlsSubject().equalsIgnoreCase(tls.tlsIssuer())) {
      return true;
    }
    return c.findings() != null && c.findings().flowRisks() != null
        && c.findings().flowRisks().contains("self_signed_certificate");
  }

  /** Expired before the traffic was recorded. */
  public static boolean expired(ConversationFacts c) {
    return problems(c).stream().anyMatch(p -> p.kind() == Kind.EXPIRED);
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
