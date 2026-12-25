package com.tracepcap.knowledge.contributor;

import com.tracepcap.analysis.service.WindowsIdentityResolverService;
import com.tracepcap.analysis.spi.HostClassificationLookup.HostFacts;
import com.tracepcap.knowledge.spi.CaseKnowledgeBuilder;
import com.tracepcap.knowledge.spi.EntityRef;
import com.tracepcap.knowledge.spi.Grade;
import com.tracepcap.knowledge.spi.KnowledgeContext;
import com.tracepcap.knowledge.spi.KnowledgeContributor;
import com.tracepcap.knowledge.spi.Relationship;
import java.util.LinkedHashMap;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

/**
 * Posts each classified host as a board entity, and — where a Windows sign-in was recovered
 * (#809) — the user as an entity plus a {@code signed-in-as} relationship. This is one of the two
 * facts the STRRAT demo showed Story mode was missing: with this on the board, "who is the victim?"
 * becomes a query, not a guess.
 */
@Component
@RequiredArgsConstructor
public class HostIdentityContributor implements KnowledgeContributor {

  static final String SIGNED_IN_AS = "signed-in-as";

  // What else the app worked out about each host (#1665): on the board, the story, the checks and
  // the chat hear it too, not only the host card. Each is optional; a lookup that fails leaves its
  // fact off rather than the host.
  private final com.tracepcap.analysis.spi.OsFingerprintLookup osFingerprints;
  private final com.tracepcap.analysis.spi.RoleLabelLookup roleLabels;
  private final com.tracepcap.analysis.spi.CaptureNetworkLookup captureNetworks;
  private final com.tracepcap.analysis.spi.WindowsLogonLookup windowsLogons;
  private final com.tracepcap.analysis.spi.IpMacObservationLookup ipMacs;
  private final com.tracepcap.analysis.spi.LinkAnnouncementLookup announcements;
  private final com.tracepcap.analysis.spi.ConversationArtifactLookup artifacts;


  @Override
  public String name() {
    return "host-identity";
  }

  @Override
  public void contribute(KnowledgeContext context, CaseKnowledgeBuilder board) {
    com.tracepcap.knowledge.spi.HostExtras extras = com.tracepcap.knowledge.spi.HostExtras.load(context.fileId(), osFingerprints, roleLabels, captureNetworks, ipMacs, announcements, artifacts);
    for (HostFacts host : context.hostFacts()) {
      EntityRef hostRef = EntityRef.host(host.ip());
      Map<String, Object> attrs = hostAttributes(host);
      extras.addTo(attrs, host);
      if (host.loggedInUserCount() > 1) {
        com.tracepcap.knowledge.spi.HostExtras.signedInUsers(windowsLogons, context.fileId(), host, attrs);
      }
      board.addEntity(hostRef, attrs);

      String user = host.loggedInUser();
      if (user != null && !user.isBlank()) {
        String source = host.loggedInUserSource();
        Map<String, Object> userAttrs = new LinkedHashMap<>();
        userAttrs.put("source", nullToUnknown(source));
        // The person's real name from the LDAP directory lookup (REPORTED), if the capture named it —
        // what the account is, beside the principal it authenticated as.
        String realName = host.loggedInUserRealName();
        if (realName != null && !realName.isBlank()) userAttrs.put("realName", realName);
        board.addEntity(EntityRef.user(user), userAttrs);
        board.addRelationship(
            // How this host's sign-in was seen, on the edge: the user entity is shared by every host
            // the account signed in on, so a source there is the last host's (#1293).
            new Relationship(hostRef, SIGNED_IN_AS, EntityRef.user(user), gradeForSource(source), name(),
                Map.of("signInSource", nullToUnknown(source))));
      }
    }
  }

  private Map<String, Object> hostAttributes(HostFacts host) {
    Map<String, Object> attrs = new LinkedHashMap<>();
    put(attrs, "deviceType", host.deviceType());
    attrs.put("confidence", host.confidence());
    put(attrs, "mac", host.mac());
    put(attrs, "manufacturer", host.manufacturer());
    put(attrs, "hostname", host.hostname());
    put(attrs, "hostnameSource", host.hostnameSource());
    if (host.ttl() != null) attrs.put("ttl", host.ttl());
    if (host.serviceRoles() != null && !host.serviceRoles().isEmpty()) {
      attrs.put("serviceRoles", host.serviceRoles());
    }
    return attrs;
  }

  /**
   * A Kerberos AS-REQ or NTLM sign-in is MEASURED (the client authenticated as this principal); an LDAP directory
   * lookup is REPORTED (a party named an account). Anything else is treated as inferred.
   */
  private Grade gradeForSource(String source) {
    if (WindowsIdentityResolverService.isSignIn(source)) return Grade.MEASURED;
    if (WindowsIdentityResolverService.SOURCE_LDAP_DN.equals(source)
        || WindowsIdentityResolverService.SOURCE_SAMR_USER_INFO.equals(source)) return Grade.REPORTED;
    return Grade.INFERRED;
  }

  private static void put(Map<String, Object> attrs, String key, String value) {
    if (value != null && !value.isBlank()) attrs.put(key, value);
  }

  private static String nullToUnknown(String s) {
    return (s == null || s.isBlank()) ? "unknown" : s;
  }
}
