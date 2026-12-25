package com.tracepcap.knowledge.question;

import com.tracepcap.common.net.OrgKind;
import com.tracepcap.common.text.Humanize;
import com.tracepcap.knowledge.spi.Answer;
import com.tracepcap.knowledge.spi.CaseKnowledge;
import com.tracepcap.knowledge.spi.Entity;
import com.tracepcap.knowledge.spi.EntityRef;
import com.tracepcap.knowledge.spi.EntityType;
import com.tracepcap.knowledge.spi.Grade;
import com.tracepcap.knowledge.spi.Relationship;
import com.tracepcap.knowledge.spi.StandardQuestion;
import com.tracepcap.knowledge.spi.Category;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.stereotype.Component;

/**
 * "Is there a large transfer worth reviewing?" — a host that moved a bulk of bytes to an external
 * endpoint whose org is <b>not</b> a known CDN or cloud provider. This is the deterministic version
 * of the mistake the LLM made on the #808 demo: it flagged an ordinary Fastly/GitHub CDN transfer
 * as "covert exfiltration". Here the CDN/cloud orgs are excluded by attribution, so only transfers
 * to a real, non-CDN destination surface — and only for <em>review</em>, never asserted as exfil.
 */
@Component
public class DataTransferQuestion implements StandardQuestion {

  static final String QUESTION = "data-transfer";

  /** Only transfers of at least this size are worth surfacing. */
  /** 5 MB as the answers write sizes (base 1024, #1340), so a flagged transfer never reads smaller. */
  static final long BULK_THRESHOLD_BYTES = 5L * 1024 * 1024;

  @Override
  public String question() {
    return QUESTION;
  }

  @Override
  public Set<Category> categories() {
    return Set.of(Category.EXFILTRATION);
  }

  @Override
  public List<Answer> answer(CaseKnowledge board) {
    List<Answer> answers = new ArrayList<>();
    for (Relationship r : board.relationshipsWithPredicate("communicates-with")) {
      Object bytesObj = r.attributes().get("bytes");
      if (!(bytesObj instanceof Number)) continue; // only the traffic edges carry a byte count
      long total = ((Number) bytesObj).longValue();
      // What the host sent, when known: a large download is not exfiltration (a 6 MB file the
      // host received used to read "sent 6 MB"). Older captures only have the total.
      Object sentObj = r.attributes().get(com.tracepcap.knowledge.contributor.TrafficContributor.SENT_BYTES);
      boolean directional = sentObj instanceof Number;
      long bytes = directional ? ((Number) sentObj).longValue() : total;
      if (bytes < BULK_THRESHOLD_BYTES) continue;
      if (r.from().type() != EntityType.HOST || r.to().type() != EntityType.EXTERNAL_SERVICE) continue;

      String org = attr(board, r.to(), "org");
      // Big cloud/CDN brands only (OrgKind.CDN): rentable VPS hosts still surface, since they
      // routinely host C2 and exfil endpoints; an unattributed org surfaces too.
      // The board's verdict (GeoOrgContributor), read the same way here if it's missing.
      String kindName = attr(board, r.to(), "orgKind");
      OrgKind kind = kindName != null ? OrgKind.valueOf(kindName) : OrgKind.classify(org);
      if (kind == OrgKind.CDN) continue; // ordinary CDN/cloud traffic — not a finding

      String country = attr(board, r.to(), "country");
      String where = org != null ? org : "an unattributed host";
      if (country != null) where += " (" + country + ")";

      Map<String, Object> attrs = new LinkedHashMap<>();
      attrs.put("host", r.from().key());
      attrs.put("external", r.to().key());
      attrs.put("bytes", bytes);
      if (org != null) attrs.put("org", org);
      if (kind != OrgKind.UNKNOWN) attrs.put("orgKind", kind.name());
      if (country != null) attrs.put("country", country);

      answers.add(
          new Answer(
              QUESTION,
              r.from().key()
                  + (directional ? " sent " : " exchanged ")
                  + Humanize.bytes(bytes)
                  + (directional ? " to " : " with ")
                  + r.to().key()
                  + " ("
                  + where
                  + ") — not a known CDN; review for data staging / exfiltration",
              Grade.INFERRED,
              List.of(r.from(), r.to()),
              List.of(Humanize.bytes(bytes) + " transferred; external org: " + (org != null ? org : "unknown")),
              attrs).withDerivation(List.of(
                  com.tracepcap.knowledge.spi.Step.of(r.from().key() + (directional ? " sent " : " exchanged ")
                      + Humanize.bytes(bytes) + (directional ? " to " : " with ") + r.to().key()
                      + ", counted from the capture's own byte totals.", null, Grade.MEASURED),
                  com.tracepcap.knowledge.spi.Step.of(r.to().key() + (org != null
                      ? " belongs to " + where + " (GeoIP), which isn't a known CDN or cloud provider."
                      : " has no network named in the GeoIP database, so nothing marks it as a CDN or cloud provider.")
                      + kindNote(kind),
                      Derivations.RULE_TRANSFER, Grade.INFERRED))));
    }
    return answers;
  }

  /** What the org's kind adds to the reasoning, for the kinds that change how a reader weighs it. */
  private static String kindNote(OrgKind kind) {
    return switch (kind) {
      case HOSTING -> " It is rentable hosting (VPS or datacentre), where anyone can run a server.";
      case VPN -> " It is a VPN or proxy provider, so whoever is behind it is somewhere else.";
      case ISP -> " It is an ISP, often a home or mobile connection.";
      default -> "";
    };
  }

  private String attr(CaseKnowledge board, EntityRef ref, String key) {
    Entity e = board.entity(ref).orElse(null);
    if (e == null) return null;
    Object v = e.attributes().get(key);
    return v == null ? null : v.toString();
  }
}
