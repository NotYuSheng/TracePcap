package com.tracepcap.knowledge.contributor;

import com.tracepcap.analysis.spi.ServiceAnnouncementLookup;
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
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

/**
 * SNMP managed in the clear (#1462): an agent queried, or written to, with a v1/v2c community. The
 * community is SNMP's password and it crosses the network readable, so anyone who sees the traffic
 * can query the device, and with a write community reconfigure it. One finding per agent:
 *
 * <ul>
 *   <li>HIGH: a default community ({@code public} / {@code private}), or a SetRequest (a write);
 *   <li>MEDIUM: any other community in clear text.
 * </ul>
 *
 * The community's value isn't in the finding; it's a captured credential, revealed only with
 * permission (Artifacts, Credentials). SNMPv3 is encrypted and never fires this.
 */
@Component
public class SnmpContributor implements KnowledgeContributor {

  public static final String SNMP_CLEARTEXT = "snmp-cleartext";

  private final ObjectProvider<ServiceAnnouncementLookup> announcements;

  public SnmpContributor(ObjectProvider<ServiceAnnouncementLookup> announcements) {
    this.announcements = announcements;
  }

  @Override
  public String name() {
    return "snmp";
  }

  @Override
  public void contribute(KnowledgeContext context, CaseKnowledgeBuilder board) {
    ServiceAnnouncementLookup lookup = announcements.getIfAvailable();
    if (lookup == null) return;
    for (var h : lookup.announcementsByProtocol(context.fileId(), "SNMP")) {
      Map<String, String> d = h.announcement().details();
      String community = d.get("community");
      int sets = parseInt(d.get("set-requests"));
      if (community == null && sets == 0) continue;
      boolean defaultCommunity = community != null && community.startsWith("a default");
      String name = d.getOrDefault("sysname", h.announcement().name());
      String agent = h.ip() + (name == null || name.isBlank() ? "" : " (" + name + ")");
      StringBuilder summary = new StringBuilder("SNMP on ").append(agent).append(" is managed in the clear");
      if (community != null) summary.append(": ").append(community);
      if (sets > 0) summary.append(community != null ? "; " : ": ").append(sets)
          .append(sets == 1 ? " write (SetRequest)" : " writes (SetRequest)");
      Map<String, Object> attrs = new LinkedHashMap<>();
      attrs.put("host", h.ip());
      if (name != null && !name.isBlank()) attrs.put("sysName", name);
      if (community != null) attrs.put("community", community);
      attrs.put("defaultCommunity", defaultCommunity);
      attrs.put("setRequests", sets);
      if (d.get("vendor") != null) attrs.put("vendor", d.get("vendor"));
      board.addFinding(new Finding(
          SNMP_CLEARTEXT,
          summary.toString(),
          defaultCommunity || sets > 0 ? Severity.HIGH : Severity.MEDIUM,
          Grade.MEASURED,
          name(),
          List.of(EntityRef.host(h.ip())),
          List.of(),
          attrs));
    }
  }

  private static int parseInt(String s) {
    if (s == null) return 0;
    try {
      return Integer.parseInt(s.trim());
    } catch (NumberFormatException e) {
      return 0;
    }
  }
}
