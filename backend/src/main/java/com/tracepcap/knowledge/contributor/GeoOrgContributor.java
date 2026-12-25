package com.tracepcap.knowledge.contributor;

import com.tracepcap.analysis.spi.ConversationLookup.ConversationFacts;
import com.tracepcap.analysis.spi.GeoOrgLookup;
import com.tracepcap.analysis.spi.GeoOrgLookup.IpAttribution;
import com.tracepcap.common.net.LocalityRules;
import com.tracepcap.knowledge.spi.CaseKnowledgeBuilder;
import com.tracepcap.knowledge.spi.EntityRef;
import com.tracepcap.knowledge.spi.KnowledgeContext;
import com.tracepcap.knowledge.spi.KnowledgeContributor;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Set;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

/**
 * Attribution for the external endpoints the capture talked to (#813): country, ASN, and org from
 * the offline GeoIP database. The geo attributes merge onto the same {@code EXTERNAL_SERVICE}
 * entities other contributors post, so a check can name where a C2 is hosted, and a data-transfer
 * check can tell a real destination from ordinary CDN traffic by its org. All INFERRED — a third
 * party's opinion about who owns a range.
 */
@Component
@RequiredArgsConstructor
public class GeoOrgContributor implements KnowledgeContributor {

  private final GeoOrgLookup geoOrgLookup;

  @Override
  public String name() {
    return "geo-org";
  }

  @Override
  public void contribute(KnowledgeContext context, CaseKnowledgeBuilder board) {
    Set<String> externals = new LinkedHashSet<>();
    LocalityRules local = context.locality();
    for (ConversationFacts conv : context.conversationFacts()) {
      addExternal(externals, conv.flow().srcIp(), local);
      addExternal(externals, conv.flow().dstIp(), local);
    }
    if (externals.isEmpty()) return;

    Map<String, IpAttribution> attribution = geoOrgLookup.attributionFor(externals);
    for (String ip : externals) {
      IpAttribution a = attribution.get(ip);
      if (a == null) continue;
      Map<String, Object> attrs = new LinkedHashMap<>();
      put(attrs, "country", a.countryCode());
      put(attrs, "asn", a.asn());
      put(attrs, "org", a.org());
      // What kind of org (#295), so a question, the story and the agent read the same verdict.
      put(attrs, "orgKind", com.tracepcap.common.net.OrgKind.label(a.org()));
      if (!attrs.isEmpty()) board.addEntity(EntityRef.external(ip), attrs);
    }
  }

  private static void addExternal(Set<String> set, String ip, LocalityRules local) {
    if (ip != null && !ip.isBlank() && !local.isLocal(ip)) set.add(ip);
  }

  private static void put(Map<String, Object> attrs, String key, String value) {
    if (value != null && !value.isBlank()) attrs.put(key, value);
  }
}
