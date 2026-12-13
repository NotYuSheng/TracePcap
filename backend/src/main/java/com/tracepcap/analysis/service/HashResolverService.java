package com.tracepcap.analysis.service;

import com.tracepcap.common.net.TsharkFields;
import java.io.BufferedReader;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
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
  /** An NTLMv2 blob opens with RespType=1, HiRespType=1 (0x0101): the mark of a client challenge. */
  private static final String BLOB_HEADER = "0101";
  private static final int BLOB_HEADER_HEX = 4;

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

  static final class State {
    // The server challenge awaiting its answer, by TCP stream. Access-ordered and capped: a flood of
    // challenges that never get an answer evicts the oldest rather than blocking later real ones.
    final Map<String, String> challenges = new LinkedHashMap<>(16, 0.75f, true) {
      @Override
      protected boolean removeEldestEntry(Map.Entry<String, String> eldest) {
        return size() > MAX_SESSIONS;
      }
    };
    final Map<String, Hash> found = new LinkedHashMap<>();

    void accept(String[] f) {
      if (f.length < FIELDS.length) return;
      String stream = f[2];
      if (stream.isBlank()) return;
      // Which NTLM message this is, by the field it carries, not the message-type string (tshark
      // prints it as "3" on some builds, "0x00000003" on others): a CHALLENGE has the server
      // challenge, an AUTHENTICATE has the NT response. One packet never has both.
      if (!f[8].isBlank()) {
        challenges.put(stream, hex(f[8]));
      } else if (!f[11].isBlank()) {
        String challenge = challenges.remove(stream);
        if (challenge != null) record(f, challenge); // no challenge seen: can't build the hash
      }
    }

    private void record(String[] f, String challenge) {
      String ntResponse = hex(f[11]);
      String user = f[9];
      String domain = f[10];
      // The client is the AUTHENTICATE's sender; the server holds the challenge.
      String client = f[3], server = f[5];
      int clientPort = parseInt(f[4]), serverPort = parseInt(f[6]);
      // A real response is an even number of hex digits; a v2 one carries the client-challenge blob,
      // whose first two bytes are 0x0101. Anything else is truncated or not NTLM: skip it.
      if (ntResponse.isEmpty() || ntResponse.length() % 2 != 0) return;
      String type;
      int mode;
      String hashcat;
      if (ntResponse.length() == NTLMV1_RESPONSE_HEX) {
        // NetNTLMv1: user::domain:lmresponse:ntresponse:challenge. The LM response isn't dissected
        // separately here; hashcat accepts the NT response repeated in its place.
        type = NETNTLMV1;
        mode = MODE_NETNTLMV1;
        hashcat = String.join(":", user + "::" + domain, ntResponse, ntResponse, challenge);
      } else if (ntResponse.length() > NTPROOF_HEX + BLOB_HEADER_HEX
          && ntResponse.regionMatches(NTPROOF_HEX, BLOB_HEADER, 0, BLOB_HEADER_HEX)) {
        // NetNTLMv2: user::domain:challenge:NTProofStr:blob.
        type = NETNTLMV2;
        mode = MODE_NETNTLMV2;
        String proof = ntResponse.substring(0, NTPROOF_HEX);
        String blob = ntResponse.substring(NTPROOF_HEX);
        hashcat = user + "::" + domain + ":" + challenge + ":" + proof + ":" + blob;
      } else {
        return; // neither a v1 response nor a v2 one with a client-challenge blob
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
