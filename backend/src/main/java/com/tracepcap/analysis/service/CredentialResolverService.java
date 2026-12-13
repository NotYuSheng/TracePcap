package com.tracepcap.analysis.service;

import com.tracepcap.common.net.TsharkFields;
import java.io.BufferedReader;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

/**
 * Cleartext credentials sent over the capture (#1528): HTTP Basic, FTP and POP3 {@code USER} /
 * {@code PASS}, IMAP {@code LOGIN} and SMTP {@code AUTH LOGIN} / {@code AUTH PLAIN}, each with
 * whether the server accepted it. One tshark pass; each TCP stream is followed through its login,
 * since a user name and its password usually arrive in different packets, and the server's answer
 * in another.
 *
 * <p>The IMAP password is read from the raw request line, not {@code imap.request.password}: tshark
 * drops that field's first and last characters, assuming quotes ({@code imapPass7} comes out as
 * {@code mapPass}). SMTP's {@code smtp.auth.*} fields are still base64, and are decoded here.
 */
@Slf4j
@Service
public class CredentialResolverService {

  static final String FILTER = "http.authbasic || http.response.code || ftp.request.command || ftp.response.code"
      + " || pop.request.command || pop.response.indicator || imap.request || imap.response"
      + " || smtp.req.command || smtp.auth.username || smtp.auth.password || smtp.response.code";

  static final String[] FIELDS = {
    "frame.number", "frame.time_epoch", "tcp.stream", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport",
    // 7-8 HTTP: the decoded Basic "user:pass", the response status; 22 the Host it was sent to
    "http.authbasic", "http.response.code",
    // 9-11 FTP
    "ftp.request.command", "ftp.request.arg", "ftp.response.code",
    // 12-14 POP3
    "pop.request.command", "pop.request.parameter", "pop.response.indicator",
    // 15-16 IMAP: the whole request line (parsed here) and the response line
    "imap.request", "imap.response",
    // 17-21 SMTP: AUTH's mechanism and argument, AUTH LOGIN's base64 lines, the reply code
    "smtp.req.command", "smtp.req.parameter", "smtp.auth.username", "smtp.auth.password", "smtp.response.code",
    "http.host"
  };

  // Request lines and URIs hold commas and spaces, so fields split on control characters.
  static final String SEPARATOR = "\u001f";

  /** At most this many distinct credentials per capture, and TCP streams followed at once. */
  static final int MAX_CREDENTIALS = 10_000;
  static final int MAX_SESSIONS = 100_000;

  public static final String ACCEPTED = "ACCEPTED";
  public static final String REFUSED = "REFUSED";
  public static final String UNKNOWN = "UNKNOWN";

  /** FTP and POP3 user names that mean "anonymous": their password is usually an email address. */
  static final Set<String> ANONYMOUS = Set.of("anonymous", "ftp");

  /**
   * One credential sent in the clear.
   *
   * @param protocol HTTP, FTP, POP3, IMAP or SMTP
   * @param mechanism how it was sent: "Basic", "USER/PASS", "LOGIN", "AUTH LOGIN", "AUTH PLAIN"
   * @param target what it was for, when known (the HTTP Host)
   * @param outcome {@link #ACCEPTED}, {@link #REFUSED}, or {@link #UNKNOWN} when the capture has no answer
   * @param anonymous an anonymous FTP login (its "password" is usually an email address)
   * @param firstFrame the frame that carried the secret, the first time it was sent
   * @param count how many times this same credential was sent
   */
  public record Credential(
      String protocol, String mechanism, String clientIp, int clientPort, String serverIp, int serverPort,
      String target, String username, String secret, String outcome, boolean anonymous, long firstFrame,
      Instant firstSeen, int count) {}

  public List<Credential> resolve(File pcap) {
    State state = new State();
    File out = null;
    try {
      out = File.createTempFile("tshark-creds-", ".tsv");
      List<String> cmd = TsharkFields.command(FIELDS, "tshark", "-r", pcap.getAbsolutePath(), "-Y", FILTER,
          "-T", "fields", "-E", "separator=" + SEPARATOR, "-E", "occurrence=f");
      Process p = new ProcessBuilder(cmd).redirectOutput(out).redirectError(ProcessBuilder.Redirect.DISCARD).start();
      if (!p.waitFor(5, TimeUnit.MINUTES)) {
        p.destroyForcibly();
        log.warn("Credential pass timed out");
        return List.of();
      }
      try (BufferedReader br = java.nio.file.Files.newBufferedReader(out.toPath(), StandardCharsets.UTF_8)) {
        String line;
        while ((line = br.readLine()) != null) {
          try {
            state.accept(TsharkFields.fold(line.split(SEPARATOR, -1), FIELDS));
          } catch (RuntimeException e) {
            log.debug("Skipped a login packet: {}", e.getMessage()); // one bad row costs only itself
          }
        }
      }
    } catch (Exception e) {
      log.warn("Credential pass failed: {}", e.getMessage());
      return List.of();
    } finally {
      if (out != null && !out.delete()) out.deleteOnExit();
    }
    List<Credential> result = state.finish();
    log.info("Credentials: {} sent in the clear", result.size());
    return result;
  }

  /** One TCP stream's login in progress. */
  static final class Session {
    String user;            // FTP / POP3: the USER awaiting its PASS
    String smtpStage;       // SMTP: "LOGIN_USER", "LOGIN_PASS" or "PLAIN" while AUTH is under way
    String imapTag;         // IMAP: the LOGIN's tag, which its answer repeats
    Pending pending;        // the credential sent, awaiting the server's answer
  }

  /** A credential sent and not yet answered. */
  record Pending(String protocol, String mechanism, String client, int clientPort, String server, int serverPort,
      String target, String user, String secret, long frame, Instant at) {}

  /** The pass's state: the streams being followed and the credentials found. */
  static final class State {
    final Map<String, Session> sessions = new HashMap<>();
    final Map<String, Credential> found = new LinkedHashMap<>();

    void accept(String[] f) {
      if (f.length < FIELDS.length) return;
      String stream = f[2];
      if (stream.isBlank()) return;
      Session s = sessions.get(stream);
      if (s == null) {
        if (sessions.size() >= MAX_SESSIONS) return;
        s = new Session();
        sessions.put(stream, s);
      }
      long frame = parseLong(f[0]);
      Instant at = instant(f[1]);
      String src = f[3], dst = f[5];
      int sport = parseInt(f[4]), dport = parseInt(f[6]);

      // HTTP
      if (!f[7].isBlank()) {
        int colon = f[7].indexOf(':');
        String user = colon < 0 ? f[7] : f[7].substring(0, colon);
        String pass = colon < 0 ? "" : f[7].substring(colon + 1);
        send(s, new Pending("HTTP", "Basic", src, sport, dst, dport, blankToNull(f[22]), user, pass, frame, at));
      }
      if (!f[8].isBlank() && s.pending != null && "HTTP".equals(s.pending.protocol())) {
        int code = parseInt(f[8]);
        if (code >= 200) answer(s, code == 401 || code == 403 || code == 407 ? REFUSED : ACCEPTED);
      }

      // FTP
      if (!f[9].isBlank()) {
        String cmd = f[9].toUpperCase(Locale.ROOT);
        if (cmd.equals("USER")) s.user = f[10];
        else if (cmd.equals("PASS")) {
          send(s, new Pending("FTP", "USER/PASS", src, sport, dst, dport, null, nullToEmpty(s.user), f[10], frame, at));
        }
      }
      if (!f[11].isBlank() && s.pending != null && "FTP".equals(s.pending.protocol())) {
        int code = parseInt(f[11]);
        if (code >= 200 && code < 300) answer(s, ACCEPTED);
        else if (code >= 400) answer(s, REFUSED);
      }

      // POP3
      if (!f[12].isBlank()) {
        String cmd = f[12].toUpperCase(Locale.ROOT);
        if (cmd.equals("USER")) s.user = f[13];
        else if (cmd.equals("PASS")) {
          send(s, new Pending("POP3", "USER/PASS", src, sport, dst, dport, null, nullToEmpty(s.user), f[13], frame, at));
        }
      }
      if (!f[14].isBlank() && s.pending != null && "POP3".equals(s.pending.protocol())) {
        answer(s, f[14].startsWith("+") ? ACCEPTED : REFUSED);
      }

      // IMAP
      if (!f[15].isBlank()) {
        List<String> tokens = imapTokens(f[15]);
        if (tokens.size() >= 4 && tokens.get(1).equalsIgnoreCase("LOGIN")) {
          s.imapTag = tokens.get(0);
          send(s, new Pending("IMAP", "LOGIN", src, sport, dst, dport, null, tokens.get(2), tokens.get(3), frame, at));
        }
      }
      if (!f[16].isBlank() && s.pending != null && "IMAP".equals(s.pending.protocol()) && s.imapTag != null) {
        String[] parts = f[16].trim().split("\\s+", 3);
        if (parts.length >= 2 && parts[0].equals(s.imapTag)) {
          answer(s, parts[1].equalsIgnoreCase("OK") ? ACCEPTED : REFUSED);
        }
      }

      // SMTP
      if (!f[17].isBlank() && f[17].equalsIgnoreCase("AUTH")) {
        String[] arg = f[18].trim().split("\\s+", 2);
        String mech = arg[0].toUpperCase(Locale.ROOT);
        if (mech.equals("LOGIN")) {
          if (arg.length > 1) {
            s.user = decode(arg[1]);
            s.smtpStage = "LOGIN_PASS";
          } else {
            s.smtpStage = "LOGIN_USER";
          }
        } else if (mech.equals("PLAIN")) {
          if (arg.length > 1) sendPlain(s, arg[1], src, sport, dst, dport, frame, at);
          else s.smtpStage = "PLAIN";
        } else {
          s.smtpStage = null; // CRAM-MD5, NTLM, XOAUTH2: not a cleartext password
        }
      }
      if (!f[19].isBlank() && s.smtpStage != null) {
        if (s.smtpStage.equals("LOGIN_USER")) {
          s.user = decode(f[19]);
          s.smtpStage = "LOGIN_PASS";
        } else if (s.smtpStage.equals("PLAIN")) {
          sendPlain(s, f[19], src, sport, dst, dport, frame, at);
        }
      }
      if (!f[20].isBlank() && "LOGIN_PASS".equals(s.smtpStage)) {
        s.smtpStage = null;
        send(s, new Pending("SMTP", "AUTH LOGIN", src, sport, dst, dport, null, nullToEmpty(s.user), decode(f[20]),
            frame, at));
      }
      if (!f[21].isBlank() && s.pending != null && "SMTP".equals(s.pending.protocol())) {
        int code = parseInt(f[21]);
        if (code >= 200 && code < 300) answer(s, ACCEPTED);
        else if (code >= 400) answer(s, REFUSED);
      }
    }

    /** AUTH PLAIN's argument: base64 of "authzid \0 user \0 password". */
    private void sendPlain(Session s, String b64, String src, int sport, String dst, int dport, long frame, Instant at) {
      s.smtpStage = null;
      String[] parts = decode(b64).split("\0", -1);
      if (parts.length < 3) return;
      send(s, new Pending("SMTP", "AUTH PLAIN", src, sport, dst, dport, null, parts[1], parts[2], frame, at));
    }

    /** A credential sent: an earlier one still unanswered on this stream is kept as unknown. */
    private void send(Session s, Pending p) {
      if (s.pending != null) record(s.pending, UNKNOWN);
      s.pending = p;
      s.user = null;
    }

    private void answer(Session s, String outcome) {
      record(s.pending, outcome);
      s.pending = null;
    }

    private void record(Pending p, String outcome) {
      String key = String.join("|", p.protocol(), p.client(), p.server(), Integer.toString(p.serverPort()),
          p.user(), p.secret());
      Credential seen = found.get(key);
      if (seen == null) {
        if (found.size() >= MAX_CREDENTIALS) return;
        found.put(key, new Credential(p.protocol(), p.mechanism(), p.client(), p.clientPort(), p.server(),
            p.serverPort(), p.target(), p.user(), p.secret(), outcome,
            ("FTP".equals(p.protocol()) || "POP3".equals(p.protocol())) && ANONYMOUS.contains(p.user().toLowerCase(Locale.ROOT)),
            p.frame(), p.at(), 1));
      } else {
        found.put(key, new Credential(seen.protocol(), seen.mechanism(), seen.clientIp(), seen.clientPort(),
            seen.serverIp(), seen.serverPort(), seen.target() != null ? seen.target() : p.target(), seen.username(),
            seen.secret(), stronger(seen.outcome(), outcome), seen.anonymous(), seen.firstFrame(), seen.firstSeen(),
            seen.count() + 1));
      }
    }

    /** Every credential, those still unanswered at the end of the capture as unknown. */
    List<Credential> finish() {
      for (Session s : sessions.values()) {
        if (s.pending != null) record(s.pending, UNKNOWN);
        s.pending = null;
      }
      return new ArrayList<>(found.values());
    }
  }

  /** Accepted once means it works; refused beats never answered. */
  static String stronger(String a, String b) {
    if (ACCEPTED.equals(a) || ACCEPTED.equals(b)) return ACCEPTED;
    if (REFUSED.equals(a) || REFUSED.equals(b)) return REFUSED;
    return UNKNOWN;
  }

  /**
   * An IMAP request line's tokens: atoms, and quoted strings with their escapes undone
   * ({@code a1 LOGIN "dave" "pa ss\"7"} gives a1, LOGIN, dave, pa ss"7).
   */
  static List<String> imapTokens(String line) {
    List<String> out = new ArrayList<>();
    String s = line.strip();
    int i = 0;
    while (i < s.length()) {
      char c = s.charAt(i);
      if (Character.isWhitespace(c)) {
        i++;
      } else if (c == '"') {
        StringBuilder b = new StringBuilder();
        i++;
        while (i < s.length() && s.charAt(i) != '"') {
          if (s.charAt(i) == '\\' && i + 1 < s.length()) i++;
          b.append(s.charAt(i++));
        }
        i++; // the closing quote
        out.add(b.toString());
      } else {
        int start = i;
        while (i < s.length() && !Character.isWhitespace(s.charAt(i))) i++;
        out.add(s.substring(start, i));
      }
    }
    return out;
  }

  /** Base64 as UTF-8 text; the text itself when it isn't base64. */
  static String decode(String b64) {
    String t = b64.trim();
    try {
      return new String(Base64.getDecoder().decode(t), StandardCharsets.UTF_8);
    } catch (IllegalArgumentException e) {
      return t;
    }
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

  private static String nullToEmpty(String s) {
    return s == null ? "" : s;
  }

  private static String blankToNull(String s) {
    return s == null || s.isBlank() ? null : s;
  }
}
