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

  /** The raw sweep (#1543): NTLM in a protocol tshark doesn't dissect, found by its signature in the
   * frame bytes ({@code NTLMSSP}, or base64 {@code TlRMTVNTUA} for text carriers). It reads each
   * frame's own payload, so a message split across TCP segments in such a protocol can be missed;
   * known carriers are reassembled by the dissector pass. */
  static final String SWEEP_FILTER = "tcp.payload && (frame contains \"NTLMSSP\" || frame contains \"TlRMTVNTUA\")";
  static final String[] SWEEP_FIELDS = {
    "frame.number", "frame.time_epoch", "tcp.stream", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport", "tcp.payload"
  };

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

  /**
   * The capture's NTLM hashes: the dissector pass (where tshark knows the carrier), then the raw
   * sweep (#1543, for carriers it doesn't). Both feed one dedup map, so a hash seen by both counts
   * once. Null when the main pass can't run (so re-analysis keeps what it had); a failed sweep only
   * logs, keeping the dissector's hashes.
   */
  public List<Hash> resolve(File pcap) {
    State state = new State();
    boolean ran = runPass(pcap, FILTER, FIELDS, row -> state.accept(TsharkFields.fold(row, FIELDS)), "dissector");
    if (!ran) return null;
    if (!runPass(pcap, SWEEP_FILTER, SWEEP_FIELDS, row -> state.acceptSweep(TsharkFields.fold(row, SWEEP_FIELDS)), "sweep")) {
      log.warn("NTLM raw sweep failed; keeping the dissector pass's hashes");
    }
    List<Hash> result = state.finish();
    log.info("Hashes: {} NTLM hash(es)", result.size());
    return result;
  }

  /** Runs one tshark field pass, handing each row (split on {@link #SEPARATOR}) to {@code consume}. */
  private boolean runPass(File pcap, String filter, String[] fields, java.util.function.Consumer<String[]> consume,
      String name) {
    File out = null;
    int rows = 0;
    try {
      out = File.createTempFile("tshark-hashes-", ".tsv");
      List<String> cmd = TsharkFields.command(fields, "tshark", "-r", pcap.getAbsolutePath(), "-Y", filter,
          "-T", "fields", "-E", "separator=" + SEPARATOR, "-E", "occurrence=f");
      Process p = new ProcessBuilder(cmd).redirectOutput(out).redirectError(ProcessBuilder.Redirect.DISCARD).start();
      if (!p.waitFor(5, TimeUnit.MINUTES)) {
        p.destroyForcibly();
        log.warn("Hash {} pass timed out", name);
        return false;
      }
      try (BufferedReader br = java.nio.file.Files.newBufferedReader(out.toPath(), StandardCharsets.UTF_8)) {
        String line;
        while ((line = br.readLine()) != null) {
          rows++;
          try {
            consume.accept(line.split(SEPARATOR, -1));
          } catch (RuntimeException e) {
            log.debug("Skipped an NTLM {} packet: {}", name, e.getMessage());
          }
        }
      }
      if (p.exitValue() != 0 && rows == 0) {
        log.warn("Hash {} pass failed: tshark exited {}", name, p.exitValue());
        return false;
      }
      return true;
    } catch (Exception e) {
      log.warn("Hash {} pass failed: {}", name, e.getMessage());
      return false;
    } finally {
      if (out != null && !out.delete()) out.deleteOnExit();
    }
  }

  /** An access-ordered challenge map, capped so unanswered challenges evict the oldest, not block new ones. */
  private static Map<String, String> challengeMap() {
    return new LinkedHashMap<>(16, 0.75f, true) {
      @Override
      protected boolean removeEldestEntry(Map.Entry<String, String> eldest) {
        return size() > MAX_SESSIONS;
      }
    };
  }

  static final class State {
    // One pairing map per pass: a dissector stream id and a sweep stream id both start at 0, so
    // sharing one map could wrongly pair across passes. The found map is shared, so a hash both
    // passes see collapses to one (keyed by its hashcat line).
    final Map<String, String> challenges = challengeMap();
    final Map<String, String> sweepChallenges = challengeMap();
    final Map<String, Hash> found = new LinkedHashMap<>();
    // Streams tshark dissected as NTLM: the sweep leaves them to the dissector pass, so a hash both
    // passes can see (the sweep also matches the base64 in an HTTP header) isn't counted twice.
    final java.util.Set<String> dissectedStreams = new java.util.HashSet<>();

    /** The dissector pass: one tshark-field row. */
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
        // Mark the stream owned by the dissector only when it yields a hash, so a stream the
        // dissector saw but couldn't fully pair still falls through to the sweep (#1543 review).
        if (challenge != null
            && recordHash(f[3], parseInt(f[4]), f[5], parseInt(f[6]), f[9], f[10], hex(f[11]), challenge,
                parseLong(f[0]), instant(f[1]))) {
          dissectedStreams.add(stream);
        }
      }
    }

    /** The raw sweep: one packet's bytes, parsed for NTLM messages (#1543). */
    void acceptSweep(String[] f) {
      if (f.length < SWEEP_FIELDS.length) return;
      String stream = f[2];
      if (stream.isBlank() || dissectedStreams.contains(stream)) return; // the dissector owns it
      byte[] payload = unhex(f[7]);
      if (payload == null) return;
      for (NtlmMessage m : NtlmMessage.findAll(payload)) {
        if (m.type() == NtlmMessage.TYPE_CHALLENGE && m.serverChallenge() != null) {
          sweepChallenges.put(stream, m.serverChallenge());
        } else if (m.type() == NtlmMessage.TYPE_AUTHENTICATE) {
          String challenge = sweepChallenges.remove(stream);
          if (challenge != null) {
            recordHash(f[3], parseInt(f[4]), f[5], parseInt(f[6]), m.user(), m.domain(), m.ntResponse(), challenge,
                parseLong(f[0]), instant(f[1]));
          }
        }
      }
    }

    /** Records a hash from a paired challenge and response; returns whether one was added or counted. */
    private boolean recordHash(String client, int clientPort, String server, int serverPort, String user,
        String domain, String ntResponse, String challenge, long frame, java.time.Instant at) {
      if (ntResponse == null) return false;
      user = user == null ? "" : user;
      domain = domain == null ? "" : domain;
      // A real response is an even number of hex digits; a v2 one carries the client-challenge blob,
      // whose first two bytes are 0x0101. Anything else is truncated or not NTLM: skip it.
      if (ntResponse.isEmpty() || ntResponse.length() % 2 != 0) return false;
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
        return false; // neither a v1 response nor a v2 one with a client-challenge blob
      }
      String key = type + "|" + client + "|" + server + "|" + hashcat;
      Hash seen = found.get(key);
      if (seen == null) {
        if (found.size() >= MAX_HASHES) return false;
        found.put(key, new Hash("NTLM", type, mode, true, client, clientPort, server, serverPort, user, domain,
            hashcat, frame, at, 1));
      } else {
        found.put(key, new Hash(seen.protocol(), seen.hashType(), seen.hashcatMode(), seen.salted(), seen.clientIp(),
            seen.clientPort(), seen.serverIp(), seen.serverPort(), seen.username(), seen.domain(), seen.hashcat(),
            seen.firstFrame(), seen.firstSeen(), seen.count() + 1));
      }
      return true;
    }

    List<Hash> finish() {
      return new ArrayList<>(found.values());
    }
  }

  /** tshark's tcp.payload hex to bytes; null if it isn't clean hex. */
  static byte[] unhex(String value) {
    if (value == null) return null;
    String h = value.replace(":", "").trim();
    if (h.isEmpty() || h.length() % 2 != 0) return null;
    byte[] b = new byte[h.length() / 2];
    try {
      for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(h.substring(i * 2, i * 2 + 2), 16);
    } catch (NumberFormatException e) {
      return null;
    }
    return b;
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
