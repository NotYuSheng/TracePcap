package com.tracepcap.knowledge.contributor;

import com.tracepcap.analysis.spi.CredentialLookup;
import com.tracepcap.analysis.spi.CredentialLookup.Credential;
import com.tracepcap.common.net.Endpoints;
import com.tracepcap.common.net.LocalityRules;
import com.tracepcap.knowledge.spi.CaseKnowledgeBuilder;
import com.tracepcap.knowledge.spi.EntityRef;
import com.tracepcap.knowledge.spi.Finding;
import com.tracepcap.knowledge.spi.Grade;
import com.tracepcap.knowledge.spi.KnowledgeContext;
import com.tracepcap.knowledge.spi.KnowledgeContributor;
import com.tracepcap.knowledge.spi.Severity;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

/**
 * Credentials the capture sent in the clear (#1528), as findings the story and checks can name
 * (#1665): which host sent which protocol's login, for which user, to which server, and whether
 * it worked. <b>Never the secret</b>, not even its mask: that stays behind {@link
 * CredentialLookup#secret}, gated and audited. A password hash is named by its type only.
 */
@Component
@RequiredArgsConstructor
public class CredentialContributor implements KnowledgeContributor {

  static final String CATEGORY = "cleartext-credential";

  /** The most the board carries, the most severe first: a brute-force run sends thousands. */
  static final int MAX = 50;

  private final CredentialLookup credentials;

  @Override
  public String name() {
    return "credentials";
  }

  @Override
  public void contribute(KnowledgeContext context, CaseKnowledgeBuilder board) {
    if (credentials == null) return;
    // Most severe first, so a brute-force run's thousand refused guesses can't push a hash off.
    var page = credentials.mostSevere(context.fileId(), MAX);
    if (page == null || page.getData() == null) return;
    LocalityRules local = context.locality();
    for (Credential c : page.getData()) {
      EntityRef client = ref(c.clientIp(), local);
      EntityRef server = ref(c.serverIp(), local);
      board.addEntity(client);
      board.addEntity(server);
      board.addFinding(new Finding(CATEGORY, summary(c), howSerious(c), Grade.MEASURED, name(),
          List.of(client, server), List.of(), attributes(c)));
    }
    if (page.getTotal() > MAX) {
      board.addFinding(new Finding(CATEGORY, "… and " + (page.getTotal() - MAX) + " more credentials sent in the clear",
          Severity.INFO, Grade.MEASURED, name(), List.of(), List.of(), Map.of("more", page.getTotal() - MAX)));
    }
  }

  /** "10.0.0.5 sent an FTP login for bob to 203.0.113.9:21 in the clear (accepted)". */
  static String summary(Credential c) {
    String what = "hash".equals(c.secretKind())
        ? "a " + (c.hashType() != null ? c.hashType() : "password") + " hash"
        : "a " + c.protocol() + " login" + (c.anonymous() ? " (anonymous)" : "");
    String user = c.username() == null || c.username().isBlank() ? "" : " for " + c.username();
    String outcome = c.outcome() == null || "UNKNOWN".equals(c.outcome()) ? "" : " (" + c.outcome().toLowerCase() + ")";
    return c.clientIp() + " sent " + what + user + " to " + Endpoints.of(c.serverIp(), c.serverPort())
        + " in the clear" + outcome + (c.count() > 1 ? ", " + c.count() + " times" : "");
  }

  /** A login that worked, or a hash to crack, is HIGH; one refused or unanswered MEDIUM; anonymous INFO. */
  static Severity howSerious(Credential c) {
    if (c.anonymous()) return Severity.INFO;
    if ("hash".equals(c.secretKind()) || "ACCEPTED".equals(c.outcome())) return Severity.HIGH;
    return Severity.MEDIUM;
  }

  /** What may be said about it. No secret and no mask, by design. */
  static Map<String, Object> attributes(Credential c) {
    Map<String, Object> a = new LinkedHashMap<>();
    a.put("protocol", c.protocol());
    if (c.mechanism() != null) a.put("mechanism", c.mechanism());
    if (c.username() != null) a.put("username", c.username());
    if (c.outcome() != null) a.put("outcome", c.outcome());
    if (c.secretKind() != null) a.put("secretKind", c.secretKind());
    if (c.hashType() != null) a.put("hashType", c.hashType());
    if (c.anonymous()) a.put("anonymous", true);
    if (c.target() != null) a.put("target", c.target());
    a.put("count", c.count());
    return a;
  }

  private static EntityRef ref(String ip, LocalityRules local) {
    return local != null && local.isLocal(ip) ? EntityRef.host(ip) : EntityRef.external(ip);
  }
}
