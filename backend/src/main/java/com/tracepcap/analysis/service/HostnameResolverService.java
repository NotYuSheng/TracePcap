package com.tracepcap.analysis.service;

import com.tracepcap.common.net.TsharkFields;
import com.tracepcap.common.net.IpLocality;
import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

/**
 * Resolves passively-observed hostnames for hosts in a PCAP capture.
 *
 * <p>Unlike the nDPI Hostname/SNI field (which records the <em>server</em> name a client connected
 * to), this service extracts names that identify the local hosts themselves, from four sources:
 *
 * <ul>
 *   <li><b>DHCP option 12</b> — the hostname a client advertises in its DHCP Request.
 *   <li><b>mDNS</b> — {@code *.local} names announced in multicast DNS A/AAAA responses.
 *   <li><b>NBNS</b> — NetBIOS names from name-service registrations/responses.
 *   <li><b>LLMNR</b> — a Windows host answering a link-local name query for its own name.
 *   <li><b>Reverse DNS</b> — PTR responses mapping an IP back to a name.
 * </ul>
 *
 * <p>A single host may be named by several sources; the most authoritative for the host's own
 * identity wins — but winner-picking no longer happens here (#512 slice 4): this extractor
 * records every claim it sees, conflict-preserving, and {@link HostnameAdjudicator} picks the
 * display winner from the persisted claims. Runs as a single read-only tshark pass and never
 * throws — on any failure it returns whatever was collected so far (possibly empty).
 */
@Slf4j
@Service
public class HostnameResolverService {

  public static final String SOURCE_REVERSE_DNS = "reverse_dns";
  public static final String SOURCE_MDNS = "mdns";
  public static final String SOURCE_NBNS = "nbns";
  public static final String SOURCE_DHCP = "dhcp";
  /**
   * The workstation name a client gives when it signs in with NTLM (#1234): the host naming
   * itself, like NBNS. Sent on Windows file-share and intranet sign-ins even when no account is
   * (anonymous sessions still carry it).
   */
  public static final String SOURCE_NTLM = "ntlm";
  public static final String SOURCE_MANUAL = "manual";
  /** A Windows host answering a Link-Local Multicast Name Resolution query for its own name (#511). */
  public static final String SOURCE_LLMNR = "llmnr";
  /**
   * The name on the certificate a server presented (#511): the server proves it, but it names a
   * service, so it only fills a gap for a host nothing else named.
   */
  public static final String SOURCE_TLS_CERT = "tls_cert";
  /**
   * The name a client asked a server for (TLS SNI or the HTTP Host header, #511): the requested name
   * of the destination, possibly one of many on a CDN, so the weakest claim of all.
   */
  public static final String SOURCE_SNI = "sni";
  /**
   * A network device's configured system name, from its LLDP or CDP announcements (#1459): what an
   * administrator named the switch, access point or phone. See {@link LinkAnnouncementResolverService}.
   */
  public static final String SOURCE_LLDP = "lldp";
  public static final String SOURCE_CDP = "cdp";

  private static final int HOSTNAME_MAX_LENGTH = 255;

  /** A discovered hostname together with how it was found. */
  public record ResolvedHostname(String hostname, String source) {}

  /** One raw claim: {@code source} asserted that {@code ip} is named {@code hostname}. */
  public record Claim(String ip, String hostname, String source) {}

  /** The row layout {@link #parseRow} reads; an IPv6 packet's source is folded into ip.src (#1357). */
  static final String[] FIELDS = {
    "_ws.col.Protocol", "ip.src", "dhcp.option.hostname", "dhcp.option.requested_ip_address", "dns.resp.name", "dns.a", "dns.aaaa", "dns.ptr.domain_name", "dns.qry.name", "nbns.name", "nbns.addr", "ntlmssp.auth.hostname",
    // DHCPv6's client FQDN (option 39, #1463), the address it asks for, its message type: 12-14
    "dhcpv6.client_domain", "dhcpv6.iaaddr.ip", "dhcpv6.msgtype"
  };

  /** DHCPv6 messages a client sends naming an address it takes: Solicit, Request, Renew, Rebind. */
  static final java.util.Set<String> DHCPV6_CLIENT_TAKES = java.util.Set.of("1", "3", "5", "6");

  /**
   * Scans the capture and returns a map of IP → resolved hostname for every host whose name could
   * be derived from DHCP, mDNS, NBNS or reverse DNS.
   */
  public List<Claim> resolve(File pcapFile) {
    // Concurrent: the stdout reader (background thread) writes while the main thread reads size().
    // Keyed by (ip, hostname, source) to dedupe repeats while preserving distinct claims.
    Map<Claim, Boolean> result = new ConcurrentHashMap<>();

    // Fields (pipe-separated, first occurrence only):
    //   0 _ws.col.Protocol  1 ip.src  2 dhcp.option.hostname
    //   3 dhcp.option.requested_ip_address  4 dns.resp.name  5 dns.a  6 dns.aaaa
    //   7 dns.ptr.domain_name  8 dns.qry.name  9 nbns.name  10 nbns.addr
    //   11 ntlmssp.auth.hostname  12 dhcpv6.client_domain  13 dhcpv6.iaaddr.ip  14 dhcpv6.msgtype
    ProcessBuilder pb =
        new ProcessBuilder(
            TsharkFields.command(
                FIELDS,
            "tshark",
            "-r",
            pcapFile.getAbsolutePath(),
            "-Y",
            "dhcp.option.hostname || (mdns && dns.flags.response==1) || nbns.name"
                + " || (llmnr && dns.flags.response==1)"
                + " || (dns.flags.response==1 && dns.qry.type==12) || ntlmssp.auth.hostname"
                + " || dhcpv6.client_domain",
            "-T",
            "fields",
            "-E",
            "separator=|",
            "-E",
            "occurrence=f"));
    pb.redirectErrorStream(false);

    Process process = null;
    ExecutorService ioExecutor = null;
    try {
      process = pb.start();
      final Process proc = process;

      // Drain stderr so it can't block stdout.
      Thread stderrThread =
          new Thread(
              () -> {
                try (BufferedReader err =
                    new BufferedReader(
                        new InputStreamReader(proc.getErrorStream(), StandardCharsets.UTF_8))) {
                  while (err.readLine() != null) {
                    // discard
                  }
                } catch (Exception ignored) {
                  // best-effort
                }
              });
      stderrThread.setDaemon(true);
      stderrThread.start();

      // Read stdout on a separate thread so a tshark that hangs while holding stdout open
      // can't block the waitFor timeout below indefinitely.
      ioExecutor = Executors.newSingleThreadExecutor();
      Future<?> stdoutTask =
          ioExecutor.submit(
              () -> {
                try (BufferedReader reader =
                    new BufferedReader(
                        new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                  String line;
                  while ((line = reader.readLine()) != null) {
                    if (!line.isEmpty()) parseRow(TsharkFields.fold(line.split("\\|", -1), FIELDS), result);
                  }
                } catch (Exception ignored) {
                  // best-effort
                }
              });

      boolean finished = process.waitFor(2, TimeUnit.MINUTES);
      if (!finished) {
        log.warn("Hostname resolution timed out; returning {} partial result(s)", result.size());
      } else {
        int exit = process.exitValue();
        if (exit != 0) {
          log.warn("Hostname resolution: tshark exited with code {}; results may be partial", exit);
        }
        // Let the reader drain any output still buffered after the process exited.
        try {
          stdoutTask.get(5, TimeUnit.SECONDS);
        } catch (Exception ignored) {
          // best-effort
        }
      }
    } catch (InterruptedException e) {
      log.warn("Hostname resolution interrupted");
      Thread.currentThread().interrupt();
    } catch (Exception e) {
      log.warn("Hostname resolution failed: {}", e.getMessage());
    } finally {
      if (process != null) process.destroyForcibly();
      if (ioExecutor != null) ioExecutor.shutdownNow();
    }

    log.info("Collected {} hostname claim(s) from DHCP/mDNS/LLMNR/NBNS/NTLM/reverse-DNS", result.size());
    return poisonersRemoved(new ArrayList<>(result.keySet()));
  }

  // ── Row parsing ─────────────────────────────────────────────────────────────

  void parseRow(String[] f, Map<Claim, Boolean> result) {
    if (f.length < 11) return;
    String proto = f[0].toUpperCase();

    // NTLM rides inside SMB, HTTP, LDAP..., so it's checked on its own, not by protocol column.
    // The sender of an AUTHENTICATE message is the client naming itself.
    if (f.length > 11 && !f[11].isBlank()) {
      String name = firstValue(f[11]);
      if (name != null && !"NULL".equals(name)) record(result, firstValue(f[1]), name, SOURCE_NTLM);
      return;
    }

    // DHCPv6 (#1463): the client names itself (option 39), the v6 counterpart of DHCP's option 12.
    // It sends from its link-local address, so the name goes only on the address it asks to take,
    // and only from a client's own Solicit, Request, Renew or Rebind: not a server's Reply, a relay's
    // forward (its outer type is all a first-occurrence read sees), a Decline (the address is someone
    // else's) or a Release.
    if (f.length > 14 && !f[12].isBlank()) {
      String ip = firstValue(f[13]);
      if (DHCPV6_CLIENT_TAKES.contains(firstValue(f[14])) && IpLocality.isHostAddress(ip) && !IpLocality.isLinkLocal(ip)) {
        record(result, ip, stripTrailingDot(firstValue(f[12])), SOURCE_DHCP);
      }
      return;
    }

    if (proto.contains("DHCP") || proto.contains("BOOTP")) {
      // option 12 hostname; IP is the requested address (option 50) or, failing that, the source.
      String ip = firstValue(f[3]);
      if (!IpLocality.isAssigned(ip)) ip = firstValue(f[1]);
      record(result, ip, f[2], SOURCE_DHCP);
    } else if (proto.equals("LLMNR")) {
      String asked = stripTrailingDot(firstValue(f[8]));
      if (asked != null && asked.toLowerCase().endsWith(".arpa")) {
        // A reverse lookup over LLMNR: the question names the address, the PTR answer the host.
        record(result, arpaToIp(asked), stripTrailingDot(firstValue(f[7])), SOURCE_LLMNR);
      } else {
        // A responder answering for its own name: the answer must be its own address. (A poisoner
        // answering for everyone's names is dropped after the pass, see poisonersRemoved.)
        String src = firstValue(f[1]);
        String ip = firstValue(f[5]);
        if (ip == null) ip = firstValue(f[6]);
        String name = stripTrailingDot(firstValue(f[4]));
        if (ip != null && ip.equals(src) && isPlausibleHostName(name)) record(result, ip, name, SOURCE_LLMNR);
      }
    } else if (proto.equals("MDNS")) {
      String ip = firstValue(f[5]);
      if (ip == null) ip = firstValue(f[6]);
      String name = stripTrailingDot(f[4]);
      // Skip service-discovery records (e.g. "_spotify-connect._tcp.local"); keep host names.
      if (isPlausibleHostName(name)) record(result, ip, name, SOURCE_MDNS);
    } else if (proto.contains("NBNS")) {
      String ip = firstValue(f[10]);
      if (!IpLocality.isAssigned(ip)) ip = firstValue(f[1]);
      record(result, ip, cleanNetbiosName(f[9]), SOURCE_NBNS);
    } else if (proto.contains("DNS")) {
      // Reverse PTR: question is "<ip>.in-addr.arpa", answer is the name.
      String ip = arpaToIp(firstValue(f[8]));
      record(result, ip, stripTrailingDot(f[7]), SOURCE_REVERSE_DNS);
    }
  }

  /** Records one claim verbatim. No winner-picking here — that is the adjudicator's job. */
  private void record(Map<Claim, Boolean> result, String ip, String rawHostname, String source) {
    if (!IpLocality.isAssigned(ip)) return;
    String hostname = cleanHostname(rawHostname);
    if (hostname == null) return;
    result.putIfAbsent(new Claim(ip, hostname, source), Boolean.TRUE);
  }

  /** More LLMNR names than this from one address: it is answering for others, not naming itself. */
  static final int MAX_LLMNR_NAMES = 2;

  /**
   * Drops every LLMNR claim of an address that answered for more than {@link #MAX_LLMNR_NAMES}
   * names: an LLMNR poisoner (Responder) answers each victim's query with its own address, and
   * would otherwise be named after whatever they looked up (#511).
   */
  static List<Claim> poisonersRemoved(List<Claim> claims) {
    Map<String, java.util.Set<String>> llmnrNames = new java.util.HashMap<>();
    for (Claim c : claims) {
      if (SOURCE_LLMNR.equals(c.source())) {
        llmnrNames.computeIfAbsent(c.ip(), k -> new java.util.HashSet<>()).add(c.hostname().toLowerCase());
      }
    }
    return claims.stream()
        .filter(c -> !SOURCE_LLMNR.equals(c.source()) || llmnrNames.get(c.ip()).size() <= MAX_LLMNR_NAMES)
        .toList();
  }

  // ── Names from conversations (#511) ──────────────────────────────────────────

  /**
   * Claims for the servers a capture's conversations reached: the name on a server's certificate,
   * and the name a client asked it for (SNI or HTTP Host). Both name the server, never the client,
   * so they land on the conversation's server side: the side that didn't open it when the opener is
   * known, else its destination. Wildcard certificate names and address literals name no one host.
   */
  public static List<Claim> fromConversations(List<PcapParserService.ConversationInfo> conversations) {
    // Distinct names per server, per source: a server known by one name is named; one known by
    // several (a proxy, a CDN, a shared host) isn't, rather than by whichever came first.
    Map<String, java.util.Set<String>> certNames = new java.util.LinkedHashMap<>();
    Map<String, java.util.Set<String>> askedNames = new java.util.LinkedHashMap<>();
    for (PcapParserService.ConversationInfo c : conversations) {
      String server = serverOf(c);
      if (!IpLocality.isHostAddress(server)) continue; // never multicast, broadcast or unset
      String cn = nameForOneHost(commonName(c.getTlsSubject()));
      if (cn != null) certNames.computeIfAbsent(server, k -> new java.util.LinkedHashSet<>()).add(cn);
      // nDPI fills the same hostname field for DNS queries, DHCP and mDNS: only a TLS, QUIC or
      // HTTP conversation's is the name the client asked this server for.
      if (isWebOrTls(c)) {
        String asked = nameForOneHost(c.getHostname() == null ? null : stripTrailingDot(c.getHostname()));
        if (asked != null) askedNames.computeIfAbsent(server, k -> new java.util.LinkedHashSet<>()).add(asked);
      }
    }
    List<Claim> out = new ArrayList<>();
    certNames.forEach((ip, names) -> { if (names.size() == 1) out.add(new Claim(ip, names.iterator().next(), SOURCE_TLS_CERT)); });
    askedNames.forEach((ip, names) -> { if (names.size() == 1) out.add(new Claim(ip, names.iterator().next(), SOURCE_SNI)); });
    return out;
  }

  /** A TLS, QUIC or HTTP conversation, by what nDPI, tshark or Suricata made of it. */
  private static boolean isWebOrTls(PcapParserService.ConversationInfo c) {
    if (c.getTlsSubject() != null || c.getJa3Client() != null || c.getJa4Client() != null) return true;
    for (String label : new String[] {c.getAppName(), c.getTsharkProtocol()}) {
      if (label == null) continue;
      String l = label.toUpperCase(java.util.Locale.ROOT);
      if (l.contains("TLS") || l.contains("SSL") || l.contains("QUIC") || l.contains("HTTP")) return true;
    }
    return false;
  }

  private static String serverOf(PcapParserService.ConversationInfo c) {
    String opener = c.getInitiatorIp();
    if (opener != null && opener.equals(c.getSrcIp())) return c.getDstIp();
    if (opener != null && opener.equals(c.getDstIp())) return c.getSrcIp();
    return c.getDstIp();
  }

  /** The CN of a distinguished name ("CN=www.example.com, O=Example" → www.example.com), or null. */
  static String commonName(String subject) {
    if (subject == null) return null;
    for (String part : subject.split("[,/]")) {
      String p = part.trim();
      if (p.regionMatches(true, 0, "CN=", 0, 3)) return p.substring(3).trim();
    }
    return null;
  }

  /**
   * The name cleaned as every source's is, or null when it names no one host: a wildcard, an
   * address literal, {@code localhost}, or anything that isn't a host name.
   */
  static String nameForOneHost(String raw) {
    String name = cleanHostname(raw);
    if (name == null || name.startsWith("*")) return null; // a wildcard names a domain's hosts
    if (com.tracepcap.common.net.Cidr.addressBytes(name) != null) return null; // an address
    String lower = name.toLowerCase(java.util.Locale.ROOT);
    if (lower.equals("localhost") || lower.startsWith("localhost.")) return null;
    boolean hostChars = name.chars().allMatch(ch -> Character.isLetterOrDigit(ch) || ch == '-' || ch == '.');
    return hostChars && name.chars().anyMatch(Character::isLetter) ? name : null;
  }

  // ── Field helpers ────────────────────────────────────────────────────────────

  /** tshark may join multiple occurrences with ','; take the first non-blank token. */
  private static String firstValue(String field) {
    if (field == null) return null;
    String trimmed = field.trim();
    if (trimmed.isEmpty()) return null;
    int comma = trimmed.indexOf(',');
    return comma >= 0 ? trimmed.substring(0, comma).trim() : trimmed;
  }

  private static String cleanHostname(String raw) {
    if (raw == null) return null;
    String h = raw.trim();
    if (h.isEmpty()) return null;
    if (h.length() > HOSTNAME_MAX_LENGTH) h = h.substring(0, HOSTNAME_MAX_LENGTH);
    return h;
  }

  private static String stripTrailingDot(String raw) {
    if (raw == null) return null;
    String h = raw.trim();
    return h.endsWith(".") ? h.substring(0, h.length() - 1) : h;
  }

  /**
   * NetBIOS names are space-padded and carry a "&lt;XX&gt;" suffix type byte. Only the machine-name
   * suffixes (00 = Workstation, 20 = Server service) identify the host itself; group/browser
   * suffixes (1b/1c/1d/1e = domain-master/browser, etc.) name the workgroup, not the host, so they
   * are dropped to avoid labelling every member with the workgroup name.
   */
  private String cleanNetbiosName(String raw) {
    if (raw == null) return null;
    String h = firstValue(raw);
    if (h == null) return null;
    int lt = h.indexOf('<');
    String suffix = null;
    if (lt >= 0) {
      int gt = h.indexOf('>', lt);
      suffix = (gt > lt ? h.substring(lt + 1, gt) : h.substring(lt + 1)).trim().toLowerCase();
      h = h.substring(0, lt);
    }
    if (suffix != null && !suffix.equals("00") && !suffix.equals("20")) return null;
    h = h.trim();
    return h.isEmpty() ? null : h;
  }

  /** Rejects mDNS service-discovery names ("_http._tcp.local") and keeps real host names. */
  private static boolean isPlausibleHostName(String name) {
    if (name == null || name.isBlank()) return false;
    String lower = name.toLowerCase();
    return !lower.startsWith("_") && !lower.contains("._tcp") && !lower.contains("._udp")
        && !lower.contains("._sub") && !lower.endsWith(".arpa");
  }

  /**
   * The address a reverse-DNS question names: {@code 4.3.2.1.in-addr.arpa} is {@code 1.2.3.4}, and
   * an {@code ip6.arpa} name (32 nibbles, last first) is the IPv6 address in RFC 5952 form, as
   * tshark writes it elsewhere, so the claim lands on the same host. Null for anything else.
   */
  static String arpaToIp(String qryName) {
    if (qryName == null) return null;
    // DNS query names may carry a trailing dot ("4.3.2.1.in-addr.arpa."); strip it first.
    String name = stripTrailingDot(qryName).toLowerCase();
    if (name.endsWith(".ip6.arpa")) return ip6ArpaToIp(name.substring(0, name.length() - ".ip6.arpa".length()));
    if (!name.endsWith(".in-addr.arpa")) return null;
    String labels = name.substring(0, name.length() - ".in-addr.arpa".length());
    String[] octets = labels.split("\\.");
    if (octets.length != 4) return null;
    StringBuilder sb = new StringBuilder();
    for (int i = octets.length - 1; i >= 0; i--) {
      sb.append(octets[i]);
      if (i > 0) sb.append('.');
    }
    // Written as tshark writes it ("010" is 10), so the claim lands on the same host.
    byte[] bytes = com.tracepcap.common.net.Cidr.addressBytes(sb.toString());
    return bytes != null && bytes.length == 4 ? com.tracepcap.common.net.Cidr.formatAddress(bytes) : null;
  }

  private static String ip6ArpaToIp(String labels) {
    String[] nibbles = labels.split("\\.");
    if (nibbles.length != 32) return null; // a partial name is a zone, not one host
    byte[] b = new byte[16];
    for (int i = 0; i < 32; i++) {
      String n = nibbles[31 - i];
      if (n.length() != 1 || Character.digit(n.charAt(0), 16) < 0) return null;
      int v = Character.digit(n.charAt(0), 16);
      b[i / 2] |= (byte) (i % 2 == 0 ? v << 4 : v);
    }
    return com.tracepcap.common.net.Cidr.formatAddress(b);
  }

}
