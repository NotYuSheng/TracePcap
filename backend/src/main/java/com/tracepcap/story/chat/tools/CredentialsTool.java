package com.tracepcap.story.chat.tools;

import com.fasterxml.jackson.databind.JsonNode;
import com.tracepcap.analysis.spi.CredentialLookup;
import com.tracepcap.story.service.LlmToolSpec;
import com.tracepcap.story.chat.ChatTool;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

/**
 * The credentials the capture sent in the clear (#1665): who sent which protocol's login for
 * which user, to which server, and whether it worked. <b>Never a secret</b>: the tool can't read
 * one, so neither can the model; the analyst reveals one on the Credentials page, audited.
 */
@Component
@RequiredArgsConstructor
class CredentialsTool implements ChatTool {

  private final CredentialLookup credentials;

  public String name() { return "credentials"; }
  public String label() { return "Credentials"; }
  public String summary() { return "logins sent in the clear, no secrets"; }
  public String example() { return "Did anyone log in over FTP?"; }

  public LlmToolSpec spec() {
    return new LlmToolSpec(name(),
        "Credentials the capture sent in the clear (FTP, POP3, IMAP, HTTP basic, Telnet…) and"
            + " password hashes (NTLM and the like): the client, the server, the protocol, the user"
            + " name, whether the login was accepted, and how often. Those that worked first. Never"
            + " the password or hash itself: it is not available to you.",
        LlmToolSpec.schema()
            .property("query", "string", "Part of a user name, protocol, address or target.")
            .property("limit", "integer", "How many to return (default 15, at most 30).")
            .build());
  }

  public Result run(ChatToolContext ctx, JsonNode args) {
    int limit = ToolArgs.limit(args, 15, 30);
    var page = credentials.credentials(ctx.fileId(), ToolArgs.text(args, "query"), 1, limit);
    List<CredentialLookup.Credential> rows = page == null || page.getData() == null ? List.of() : page.getData();
    if (rows.isEmpty()) return Result.of("no credentials sent in the clear", Map.of("credentials", List.of()));
    List<Map<String, Object>> out = rows.stream().map(c -> {
      Map<String, Object> m = new LinkedHashMap<>();
      m.put("client", c.clientIp());
      m.put("server", com.tracepcap.common.net.Endpoints.of(c.serverIp(), c.serverPort()));
      m.put("protocol", c.protocol());
      if (c.mechanism() != null) m.put("mechanism", c.mechanism());
      m.put("username", c.username());
      m.put("outcome", c.outcome());
      m.put("kind", c.secretKind());
      if (c.hashType() != null) m.put("hashType", c.hashType());
      if (c.anonymous()) m.put("anonymous", true);
      m.put("times", c.count());
      return m;
    }).toList();
    long total = page.getTotal();
    return Result.of(total + (total == 1 ? " credential" : " credentials") + " sent in the clear",
        ArtifactsTool.withTotal(total, "credentials", out));
  }
}
