package com.tracepcap.monitor.service;

import com.tracepcap.monitor.entity.NetworkChangeEventEntity.Severity;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Which new artifacts are worth an event of their own (#1536), and how bad. Everything else new is
 * counted in one INFO event per kind per capture, so a busy network's new websites don't bury the
 * timeline.
 *
 * <ul>
 *   <li>CRITICAL: a file a scan flagged as malicious; a login sent in the clear that worked.
 *   <li>WARNING: a refused login, or a password hash (crackable); a name with no answer; a
 *       certificate that's self-signed, expired when seen, or new on a server that showed another;
 *       a scripting user agent; a web path that mostly errors.
 * </ul>
 */
final class ArtifactEventRules {

  private ArtifactEventRules() {}

  /** Tools and libraries, not browsers: a new one is often a script or malware on the network. */
  private static final Pattern SCRIPT_AGENT =
      Pattern.compile(
          "^(curl|wget|python-requests|python-urllib|python/|aiohttp|go-http-client|java/|libwww-perl"
              + "|powershell|windowspowershell|winhttp|nmap|masscan|sqlmap|nikto|zgrab|httpie|axios/|node-fetch)"
              + "|\\b(windows)?powershell\\b|\\bnmap\\b",
          Pattern.CASE_INSENSITIVE);

  static boolean scriptAgent(String userAgent) {
    return userAgent != null && SCRIPT_AGENT.matcher(userAgent.trim().toLowerCase(Locale.ROOT)).find();
  }

  /** A path asked at least 5 times that failed more often than it worked: probing or a broken app. */
  static boolean erroring(long requests, long ok, long clientErrors, long serverErrors) {
    return requests >= 5 && clientErrors + serverErrors > ok;
  }

  /** A login's severity, or null when it's only counted. */
  static Severity login(String secretKind, String outcome, boolean anonymous) {
    if ("hash".equals(secretKind)) return Severity.WARNING;
    if (anonymous) return null; // anonymous FTP: public by design
    if ("ACCEPTED".equals(outcome)) return Severity.CRITICAL;
    if ("REFUSED".equals(outcome)) return Severity.WARNING;
    return null;
  }
}
