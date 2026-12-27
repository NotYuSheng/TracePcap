package com.tracepcap.analysis.spi;

import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;

/** Read port for the Windows logins seen on a host (#812). */
public interface WindowsLogonLookup {

  /**
   * One account seen on one host.
   *
   * @param evidence {@code kerberos_as_req} (signed in) or {@code ldap_dn} (looked up)
   * @param folderKind {@code USERS} (Windows' default Users folder, normally people) or {@code
   *     CUSTOM} (an organisation-made folder: could be a person, a computer or a group); null for
   *     Kerberos
   * @param candidateOnly true for custom-folder lookups: shown to the analyst, never used by default
   */
  record WindowsLogon(
      String username,
      String evidence,
      String directoryEntry,
      String folder,
      String folderKind,
      String domain,
      LocalDateTime firstSeen,
      LocalDateTime lastSeen,
      int seenCount,
      boolean candidateOnly) {}

  /** The host's logins, oldest first. Empty when none were seen. */
  List<WindowsLogon> logonsFor(UUID fileId, String ip);

  /**
   * Evidence where the host itself signed in as the account (a Kerberos AS-REQ or an NTLM
   * AUTHENTICATE): MEASURED. For modules outside {@code analysis}, which read it here rather than
   * from the resolver service.
   */
  static boolean isSignInEvidence(String evidence) {
    return com.tracepcap.analysis.service.WindowsIdentityResolverService.isSignIn(evidence);
  }

  /**
   * Evidence where a party looked an account up rather than signing in as it (an LDAP directory
   * entry, or a SAMR answer naming the account's owner): REPORTED.
   */
  static boolean isLookupEvidence(String evidence) {
    return com.tracepcap.analysis.service.WindowsIdentityResolverService.SOURCE_LDAP_DN.equals(evidence)
        || com.tracepcap.analysis.service.WindowsIdentityResolverService.SOURCE_SAMR_USER_INFO.equals(evidence);
  }

  /**
   * Device types where an LDAP lookup is not taken as a sign-in (#812 decision 1): servers and
   * routers look users up all day (directory sync, mail, file ACLs). String literals because
   * DeviceTypes lives in hostclassification, which analysis must not depend on.
   */
  java.util.Set<String> NO_LDAP_SIGN_IN =
      java.util.Set.of("SERVER", "ROUTER", "DNS_SERVER", "WEB_SERVER", "API_SERVER");

  /**
   * The accounts that signed in on a host, by the host label's rule: Kerberos and NTLM sign-ins
   * when there are any, otherwise LDAP lookups in the default Users folder, never on a server or
   * router, never a custom-folder candidate; each account once, ignoring case. What "the host's
   * signed-in users" means everywhere (the board, the chat, the host label in analysis).
   */
  static List<String> signedInAccounts(List<WindowsLogon> logons, String deviceType) {
    if (logons == null || logons.isEmpty()) return List.of();
    List<String> signIns = distinctIgnoreCase(logons.stream()
        .filter(l -> !l.candidateOnly() && l.username() != null
            && com.tracepcap.analysis.service.WindowsIdentityResolverService.isSignIn(l.evidence()))
        .map(WindowsLogon::username).toList());
    if (!signIns.isEmpty()) return signIns;
    if (deviceType != null && NO_LDAP_SIGN_IN.contains(deviceType)) return List.of();
    return distinctIgnoreCase(logons.stream()
        .filter(l -> !l.candidateOnly() && l.username() != null
            && com.tracepcap.analysis.service.WindowsIdentityResolverService.SOURCE_LDAP_DN.equals(l.evidence()))
        .map(WindowsLogon::username).toList());
  }

  /** Accounts once each, ignoring case: Kerberos and NTLM can spell the same account differently. */
  static List<String> distinctIgnoreCase(List<String> names) {
    java.util.Map<String, String> seen = new java.util.LinkedHashMap<>();
    for (String n : names) seen.putIfAbsent(n.toLowerCase(java.util.Locale.ROOT), n);
    return List.copyOf(seen.values());
  }

  /**
   * Who was on a host at a given moment (#812 follow-up), answered only when it's unambiguous.
   *
   * @param username the one account, or null when there are several
   * @param accountCount how many accounts had logged in by then (at least 1)
   * @param firstLoginAt when that account was first seen logging in; null when there are several
   */
  record UserAtTime(String username, int accountCount, LocalDateTime firstLoginAt) {}

  /** Answers {@link UserAtTime} for any of a fixed set of hosts. */
  @FunctionalInterface
  interface AccountsAtTime {
    AccountsAtTime NONE = (ip, when) -> null;

    /** The account(s) logged in on {@code ip} at or before {@code when}; null if none. */
    UserAtTime at(String ip, LocalDateTime when);
  }

  /**
   * Loads the logins for these hosts once, for answering many rows (a page of conversations). Same
   * rule as the host label: Kerberos logins decide when there are any by then, otherwise LDAP
   * lookups in the default Users folder, never on server/router hosts, and never custom-folder
   * candidates. A capture records logins but rarely logouts, so this is "logged in by then", not
   * "still signed in".
   */
  AccountsAtTime accountsAtTime(UUID fileId, java.util.Collection<String> ips);
}
