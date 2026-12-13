package com.tracepcap.analysis.service;

import com.tracepcap.common.net.TsharkFields;
import java.io.BufferedReader;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

/**
 * Password hashes seen on the wire (#1528): NetNTLMv1 / v2 from NTLM authentication, wherever
 * tshark dissects NTLMSSP (SMB, HTTP, LDAP, DCE/RPC, SMTP / IMAP / POP). One pass; the server's
 * challenge (an NTLM CHALLENGE, message type 2) is paired with the client's answer (an
 * AUTHENTICATE, type 3) on the same TCP stream, and the two are written as a hashcat line the
 * analyst can crack offline.
 *
 * <p>These hashes are <b>salted</b> by the server's challenge, so a lookup table can't reverse
 * them; cracking means running a wordlist against them. What's next: the same for Kerberos, and a
 * raw {@code NTLMSSP} sweep for protocols tshark doesn't dissect.
 */
@Slf4j
@Service
public class HashResolverService {

  static final String FILTER = "ntlmssp.ntlmserverchallenge || ntlmssp.auth.ntresponse";

  static final String[] FIELDS = {
    "frame.number", "frame.time_epoch", "tcp.stream", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport",
    "ntlmssp.messagetype", "ntlmssp.ntlmserverchallenge", "ntlmssp.auth.username", "ntlmssp.auth.domain",
    "ntlmssp.auth.ntresponse"
  };

  static final String SEPARATOR = "\u001f";

  /** At most this many distinct hashes per capture, and NTLM exchanges tracked at once. */
  static final int MAX_HASHES = 10_000;
  static final int MAX_SESSIONS = 100_000;

  public static final String NETNTLMV1 = "NetNTLMv1";
  public static final String NETNTLMV2 = "NetNTLMv2";
  public static final int MODE_NETNTLMV1 = 5500;
  public static final int MODE_NETNTLMV2 = 5600;

  /** An NTLMv2 response is NTProofStr (16 bytes) then the blob; v1's is a flat 24 bytes. */
  private static final int NTPROOF_HEX = 32;
  private static final int NTLMV1_RESPONSE_HEX = 48;

  /**
   * One password hash, as a hashcat line.
   *
   * @param hashType {@link #NETNTLMV1} or {@link #NETNTLMV2}
   * @param hashcatMode the hashcat mode for it ({@link #MODE_NETNTLMV1} / {@link #MODE_NETNTLMV2})
   * @param hashcat the full hashcat line, to crack offline
   * @param firstFrame the AUTHENTICATE frame, the first time this hash was seen
   */
  public record Hash(
      String protocol, String hashType, int hashcatMode, boolean salted, String clientIp, int clientPort,
      String serverIp, int serverPort, String username, String domain, String hashcat, long firstFrame,
      Instant firstSeen, int count) {}

  /** The capture's hashes; null when the pass failed (tshark couldn't run, or errored and wrote nothing). */
  public List<Hash> resolve(File pcap) {
    State state = new State();
    int rows = 0;
    File out = null;
    try {
      out = File.createTempFile("tshark-hashes-", ".tsv");
      List<String> cmd = TsharkFields.command(FIELDS, "tshark", "-r", pcap.getAbsolutePath(), "-Y", FILTER,
          "-T", "fields", "-E", "separator=" + SEPARATOR, "-E", "occurrence=f");
      Process p = new ProcessBuilder(cmd).redirectOutput(out).redirectError(ProcessBuilder.Redirect.DISCARD).start();
      if (!p.waitFor(5, TimeUnit.MINUTES)) {
        p.destroyForcibly();
        log.warn("Hash pass timed out");
        return null;
      }
      try (BufferedReader br = java.nio.file.Files.newBufferedReader(out.toPath(), StandardCharsets.UTF_8)) {
        String line;
        while ((line = br.readLine()) != null) {
          rows++;
          try {
            state.accept(TsharkFields.fold(line.split(SEPARATOR, -1), FIELDS));
          } catch (RuntimeException e) {
            log.debug("Skipped an NTLM packet: {}", e.getMessage());
          }
        }
      }
      if (p.exitValue() != 0 && rows == 0) {
        log.warn("Hash pass failed: tshark exited {}", p.exitValue());
        return null;
      }
    } catch (Exception e) {
      log.warn("Hash pass failed: {}", e.getMessage());
      return null;
    } finally {
      if (out != null && !out.delete()) out.deleteOnExit();
    }
    List<Hash> result = state.finish();
    log.info("Hashes: {} NTLM hash(es)", result.size());
    return result;
  }

  /** One TCP stream's NTLM exchange: the server's challenge, until the client answers it. */
  static final class Session {
    String challenge; // the CHALLENGE's ServerChallenge (8 bytes hex), awaiting the AUTHENTICATE
  }

  static final class State {
    final Map<String, Session> sessions = new HashMap<>();
    final Map<String, Hash> found = new LinkedHashMap<>();

    void accept(String[] f) {
      if (f.length < FIELDS.length) return;
      String stream = f[2];
      if (stream.isBlank()) return;
      String type = f[7];

      // CHALLENGE (type 2): remember the server's challenge for this stream.
      if (!f[8].isBlank()) {
        Session s = sessions.get(stream);
        if (s == null) {
          if (sessions.size() >= MAX_SESSIONS) return;
          s = new Session();
          sessions.put(stream, s);
        }
        s.challenge = hex(f[8]);
        return;
      }

      // AUTHENTICATE (type 3): pair the response with the challenge and write a hash.
      if ("0x00000003".equalsIgnoreCase(type) && !f[11].isBlank()) {
        Session s = sessions.remove(stream);
        if (s == null || s.challenge == null) return; // no challenge seen: can't build the hash
        record(f, s.challenge);
      }
    }

    private void record(String[] f, String challenge) {
      String ntResponse = hex(f[11]);
      String user = f[9];
      String domain = f[10];
      // The client is the AUTHENTICATE's sender; the server holds the challenge.
      String client = f[3], server = f[5];
      int clientPort = parseInt(f[4]), serverPort = parseInt(f[6]);
      String type;
      int mode;
      String hashcat;
      if (ntResponse.length() == NTLMV1_RESPONSE_HEX) {
        // NetNTLMv1: user::domain:lmresponse:ntresponse:challenge. The LM response isn't dissected
        // separately here; hashcat accepts the NT response repeated in its place.
        type = NETNTLMV1;
        mode = MODE_NETNTLMV1;
        hashcat = String.join(":", user + "::" + domain, ntResponse, ntResponse, challenge);
      } else if (ntResponse.length() > NTPROOF_HEX) {
        // NetNTLMv2: user::domain:challenge:NTProofStr:blob.
        type = NETNTLMV2;
        mode = MODE_NETNTLMV2;
        String proof = ntResponse.substring(0, NTPROOF_HEX);
        String blob = ntResponse.substring(NTPROOF_HEX);
        hashcat = user + "::" + domain + ":" + challenge + ":" + proof + ":" + blob;
      } else {
        return; // too short to be either
      }
      String key = type + "|" + client + "|" + server + "|" + hashcat;
      Hash seen = found.get(key);
      if (seen == null) {
        if (found.size() >= MAX_HASHES) return;
        found.put(key, new Hash("NTLM", type, mode, true, client, clientPort, server, serverPort, user, domain,
            hashcat, parseLong(f[0]), instant(f[1]), 1));
      } else {
        found.put(key, new Hash(seen.protocol(), seen.hashType(), seen.hashcatMode(), seen.salted(), seen.clientIp(),
            seen.clientPort(), seen.serverIp(), seen.serverPort(), seen.username(), seen.domain(), seen.hashcat(),
            seen.firstFrame(), seen.firstSeen(), seen.count() + 1));
      }
    }

    List<Hash> finish() {
      return new ArrayList<>(found.values());
    }
  }

  /** tshark writes these byte fields as hex, sometimes with ':' between octets. */
  static String hex(String value) {
    return value == null ? "" : value.replace(":", "").trim().toLowerCase(java.util.Locale.ROOT);
  }

  private static Instant instant(String epoch) {
    if (epoch == null || epoch.isBlank()) return null;
    try {
      double s = Double.parseDouble(epoch);
      long secs = (long) Math.floor(s);
      return Instant.ofEpochSecond(secs, Math.round((s - secs) * 1_000_000_000L));
    } catch (NumberFormatException e) {
      return null;
    }
  }

  private static int parseInt(String v) {
    try {
      return v == null || v.isBlank() ? 0 : Integer.parseInt(v.trim());
    } catch (NumberFormatException e) {
      return 0;
    }
  }

  private static long parseLong(String v) {
    try {
      return v == null || v.isBlank() ? 0 : Long.parseLong(v.trim());
    } catch (NumberFormatException e) {
      return 0;
    }
  }
}
