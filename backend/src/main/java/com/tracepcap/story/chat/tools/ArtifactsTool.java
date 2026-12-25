package com.tracepcap.story.chat.tools;

import com.fasterxml.jackson.databind.JsonNode;
import com.tracepcap.analysis.spi.ConversationArtifactLookup;
import com.tracepcap.story.chat.ChatTool;
import com.tracepcap.story.service.LlmToolSpec;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

/**
 * The capture's websites, server certificates and HTTP user agents (#1528), for the chat and the
 * agent (#1665): the Artifacts page's lists, which the AI couldn't see before.
 */
@Component
@RequiredArgsConstructor
class ArtifactsTool implements ChatTool {

  private final ConversationArtifactLookup artifacts;

  public String name() { return "artifacts"; }
  public String label() { return "Websites, certificates, user agents"; }
  public String summary() { return "sites reached, server certificates, user agents"; }
  public String example() { return "Any self-signed certificates?"; }

  public LlmToolSpec spec() {
    return new LlmToolSpec(name(),
        "What the capture's conversations show beyond addresses, the most seen first. websites: the"
            + " server names clients reached (from TLS SNI, the HTTP Host or a DNS answer) with their"
            + " servers, clients, applications, bytes and whether encrypted. certificates: server"
            + " certificates with subject, issuer, validity, names covered, self-signed, key and the"
            + " servers that sent them. user_agents: HTTP user agents and their clients. Each lists"
            + " only a sample of its clients: for the sites one host reached, use get_host"
            + " (websitesReached). 'total' says how many there are in all.",
        LlmToolSpec.schema()
            .enumProperty("kind", "Which list (default websites).", List.of("websites", "certificates", "user_agents"))
            .property("query", "string", "Part of the name, subject, issuer or user agent.")
            .property("limit", "integer", "How many to return (default 10, at most 25).")
            .build());
  }

  public Result run(ChatToolContext ctx, JsonNode args) {
    String kind = ToolArgs.text(args, "kind");
    String query = ToolArgs.text(args, "query");
    // Small, so a result fits the agent's cap on one tool result (a certificate is a long row).
    int limit = ToolArgs.limit(args, 10, 25);
    if ("certificates".equals(kind)) {
      var page = artifacts.certificates(ctx.fileId(), query, 1, limit);
      List<Map<String, Object>> rows = page.getData().stream().map(c -> {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("subject", c.subject());
        m.put("issuer", c.issuer());
        m.put("notBefore", String.valueOf(c.notBefore()));
        m.put("notAfter", String.valueOf(c.notAfter()));
        if (c.sans() != null && !c.sans().isEmpty()) m.put("names", c.sans().stream().limit(5).toList());
        if (c.selfSigned()) m.put("selfSigned", true);
        if (c.keyType() != null) m.put("key", c.keyType() + (c.keyBits() != null ? " " + c.keyBits() : ""));
        m.put("servers", c.servers());
        m.put("conversations", c.conversations());
        return m;
      }).toList();
      return Result.of(page.getTotal() + " certificates", withTotal(page.getTotal(), "certificates", rows));
    }
    if ("user_agents".equals(kind)) {
      var page = artifacts.userAgents(ctx.fileId(), query, 1, limit);
      List<Map<String, Object>> rows = page.getData().stream().map(u -> {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("userAgent", u.userAgent());
        m.put("conversations", u.conversations());
        m.put("clients", u.clients());
        m.put("clientCount", u.clientCount());
        return m;
      }).toList();
      return Result.of(page.getTotal() + " user agents", withTotal(page.getTotal(), "userAgents", rows));
    }
    var page = artifacts.websites(ctx.fileId(), query, 1, limit);
    List<Map<String, Object>> rows = page.getData().stream().map(w -> {
      Map<String, Object> m = new LinkedHashMap<>();
      m.put("name", w.name());
      m.put("conversations", w.conversations());
      m.put("bytes", w.bytes());
      m.put("encrypted", w.encrypted());
      m.put("servers", w.servers());
      m.put("clients", w.clients());
      m.put("clientCount", w.clientCount());
      if (w.apps() != null && !w.apps().isEmpty()) m.put("apps", w.apps());
      return m;
    }).toList();
    return Result.of(page.getTotal() + " websites", withTotal(page.getTotal(), "websites", rows));
  }

  /** The total first, so a result cut at the agent's size cap still says how many there are. */
  static Map<String, Object> withTotal(long total, String key, Object rows) {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("total", total);
    m.put(key, rows);
    return m;
  }
}
