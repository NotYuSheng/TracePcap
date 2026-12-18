package com.tracepcap.extraction.service;

import com.tracepcap.analysis.spi.ConversationLookup.ConversationFacts;
import com.tracepcap.common.net.TsharkFields;
import jakarta.mail.BodyPart;
import jakarta.mail.Multipart;
import jakarta.mail.Part;
import jakarta.mail.Session;
import jakarta.mail.internet.InternetAddress;
import jakarta.mail.internet.MimeMessage;
import jakarta.mail.internet.MimeUtility;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import lombok.extern.slf4j.Slf4j;

/**
 * Files carried by SMB, email and TFTP (#1483), beside HTTP's: what tshark exports for SMB and
 * email ({@code --export-objects smb / imf}), and TFTP transfers reassembled from their blocks,
 * since the bundled tshark (3.6) exports none. Each keeps where it came from: the SMB share and
 * path, the email's From / To / Subject, the TFTP file, and its conversation. An email's
 * attachments are their own files, linked to the .eml.
 */
@Slf4j
final class ProtocolObjects {

  private ProtocolObjects() {}

  /** One exported file and its context; an email's attachments ride with it. */
  record Found(File file, String method, String name, UUID conversationId, String detail, List<Attachment> attachments) {}

  /** One attachment of an email. */
  record Attachment(String name, byte[] data) {}

  /** Where an endpoint pair maps back to a conversation. */
  interface Conversations {
    UUID find(String srcIp, Integer srcPort, String dstIp, Integer dstPort);
  }

  static final int TIMEOUT_SECONDS = 120;

  // ── SMB ────────────────────────────────────────────────────────────────────

  private static final String[] SMB_FIELDS =
      {"smb2.filename", "smb.file", "smb2.tree", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport"};

  static List<Found> smb(File pcap, File dir, Conversations convs) {
    if (!export(pcap, "smb", dir)) return List.of();
    File[] files = dir.listFiles(File::isFile);
    if (files == null || files.length == 0) return List.of();
    // The requests that named files: their path, share and conversation.
    List<String[]> named = new ArrayList<>();
    forEachRow(pcap, "smb2.filename || smb.file", SMB_FIELDS, row -> {
      if (!row[0].isBlank() || !row[1].isBlank()) named.add(row);
    });
    List<Found> out = new ArrayList<>();
    for (File f : files) {
      String path = unescape(f.getName());
      String[] row = bestRequest(path, named);
      UUID conv = row == null ? null : convs.find(row[3], port(row[4]), row[5], port(row[6]));
      String share = row == null || row[2].isBlank() ? "" : row[2];
      String full = row == null ? path : (!row[0].isBlank() ? row[0] : row[1]);
      out.add(new Found(f, "tshark_smb", baseName(path), conv, "SMB " + join(share, full), List.of()));
    }
    return out;
  }

  /**
   * The request that named this exported path: the one whose path the export's ends with, the
   * longest such; else the only one with the same file name. Null when none,
   * or when two different requests share only the file name: a wrong share is worse than none.
   */
  static String[] bestRequest(String exported, List<String[]> named) {
    String e = normalisePath(exported);
    String[] best = null;
    int bestLen = -1;
    List<String[]> sameName = new ArrayList<>();
    for (String[] r : named) {
      String rp = normalisePath(!r[0].isBlank() ? r[0] : r[1]);
      if (rp.isEmpty()) continue;
      if ((e.endsWith("\\" + rp) || e.equals(rp)) && rp.length() > bestLen) {
        best = r;
        bestLen = rp.length();
      }
      if (baseName(rp).equals(baseName(e))) sameName.add(r);
    }
    if (best != null) return best;
    long distinct = sameName.stream().map(r -> normalisePath(!r[0].isBlank() ? r[0] : r[1])).distinct().count();
    return distinct == 1 ? sameName.get(0) : null;
  }

  private static String normalisePath(String p) {
    String s = p.trim().replace('/', '\\').toLowerCase(Locale.ROOT);
    while (s.startsWith("\\")) s = s.substring(1);
    return s;
  }

  // ── Email ──────────────────────────────────────────────────────────────────

  private static final String[] IMF_FIELDS = {"imf.subject", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport"};

  static List<Found> email(File pcap, File dir, Conversations convs, long maxBytes) {
    if (!export(pcap, "imf", dir)) return List.of();
    File[] files = dir.listFiles(File::isFile);
    if (files == null || files.length == 0) return List.of();
    // Each message's conversation, by its decoded subject, in the order they were sent: tshark
    // names a repeated subject "Subject(1).eml", "Subject(2).eml" in that order.
    Map<String, List<UUID>> bySubject = new HashMap<>();
    forEachRow(pcap, "imf", IMF_FIELDS, row -> {
      UUID c = convs.find(row[1], port(row[2]), row[3], port(row[4]));
      bySubject.computeIfAbsent(decode(row[0]), k -> new ArrayList<>()).add(c);
    });
    List<Found> out = new ArrayList<>();
    java.util.Arrays.sort(files);
    for (File f : files) {
      Mail mail = parse(f, maxBytes);
      String detail = "Email" + (mail.from() != null ? " from " + mail.from() : "") + (mail.to() != null ? " to " + mail.to() : "")
          + (mail.subject() != null ? ": " + mail.subject() : "");
      List<UUID> candidates = bySubject.getOrDefault(mail.subject() == null ? "" : mail.subject().trim(), List.of());
      int n = copyNumber(f.getName());
      UUID conv = n < candidates.size() ? candidates.get(n) : candidates.size() == 1 ? candidates.get(0) : null;
      out.add(new Found(f, "tshark_imf", f.getName(), conv, detail, mail.attachments()));
    }
    return out;
  }

  /** "Invoice(2).eml" → 2; "Invoice.eml" → 0. */
  static int copyNumber(String name) {
    java.util.regex.Matcher m = java.util.regex.Pattern.compile("\\((\\d+)\\)\\.[^.]+$").matcher(name);
    return m.find() ? Integer.parseInt(m.group(1)) : 0;
  }

  private static String decode(String s) {
    try {
      return s == null ? "" : MimeUtility.decodeText(s.trim()).trim();
    } catch (Exception e) {
      return s.trim();
    }
  }

  /** An email's headers and attachments. */
  record Mail(String from, String to, String subject, List<Attachment> attachments) {}

  /**
   * Reads an .eml: its headers first, then each part with a file name as an attachment. The file
   * is read lazily (a shared stream), so a large message isn't held in memory, and a part that
   * can't be read is skipped without losing the headers or the other attachments.
   */
  static Mail parse(File eml, long maxBytes) {
    try (var in = new jakarta.mail.util.SharedFileInputStream(eml)) {
      return parse(new MimeMessage(Session.getInstance(new Properties()), in), maxBytes);
    } catch (Exception e) {
      log.debug("Couldn't read email {}: {}", eml.getName(), e.getMessage());
      return new Mail(null, null, null, List.of());
    }
  }

  private static Mail parse(MimeMessage m, long maxBytes) {
    String from = null;
    String to = null;
    String subject = null;
    try {
      from = m.getFrom() == null || m.getFrom().length == 0 ? null : m.getFrom()[0].toString();
    } catch (Exception ignored) {
      // a malformed From: none
    }
    try {
      to = m.getAllRecipients() == null ? null
          : String.join(", ", java.util.Arrays.stream(m.getAllRecipients()).map(a -> a instanceof InternetAddress ia ? ia.toUnicodeString() : a.toString()).toList());
    } catch (Exception ignored) {
      // a malformed To: none
    }
    try {
      subject = m.getSubject();
    } catch (Exception ignored) {
      // a malformed Subject: none
    }
    List<Attachment> atts = new ArrayList<>();
    collect(m, atts, maxBytes, 0);
    return new Mail(from, to, subject, atts);
  }

  private static void collect(Part p, List<Attachment> out, long maxBytes, int depth) {
    if (depth > 10 || out.size() >= 100) return;
    try {
      if (p.isMimeType("multipart/*") && p.getContent() instanceof Multipart mp) {
        for (int i = 0; i < mp.getCount(); i++) {
          BodyPart part;
          try {
            part = mp.getBodyPart(i);
          } catch (Exception e) {
            continue;
          }
          collect(part, out, maxBytes, depth + 1);
        }
        return;
      }
      if (p.isMimeType("message/rfc822") && p.getContent() instanceof Part inner) {
        collect(inner, out, maxBytes, depth + 1);
        return;
      }
      String name = p.getFileName();
      if (name == null) return;
      name = MimeUtility.decodeText(name);
      try (InputStream in = p.getInputStream()) {
        byte[] data = readAtMost(in, maxBytes + 1);
        if (data.length > 0 && data.length <= maxBytes) out.add(new Attachment(baseName(name), data));
      }
    } catch (Exception e) {
      log.debug("Skipped an unreadable email part: {}", e.getMessage());
    }
  }

  // ── TFTP ───────────────────────────────────────────────────────────────────

  private static final String[] TFTP_FIELDS = {"tftp.opcode", "tftp.block", "tftp.source_file", "tftp.destination_file",
      "ip.src", "udp.srcport", "ip.dst", "udp.dstport", "data.data"};

  /** A TFTP transfer reassembled from its data blocks. */
  record Transfer(String name, String senderIp, Integer senderPort, String receiverIp, Integer receiverPort,
      boolean read, byte[] data) {}

  static List<Found> tftp(File pcap, File dir, Conversations convs, long maxBytes) {
    Tftp state = new Tftp(maxBytes);
    forEachRow(pcap, "tftp", TFTP_FIELDS, state::accept);
    List<Found> out = new ArrayList<>();
    int n = 0;
    for (Transfer t : state.transfers()) {
      try {
        File f = new File(dir, (n++) + "-" + sanitize(t.name()));
        java.nio.file.Files.write(f.toPath(), t.data());
        UUID conv = convs.find(t.senderIp(), t.senderPort(), t.receiverIp(), t.receiverPort());
        String detail = "TFTP " + (t.read() ? "read of " : "write of ") + t.name() + " (" + t.senderIp() + " → " + t.receiverIp() + ")";
        out.add(new Found(f, "tftp_reassembly", t.name(), conv, detail, List.of()));
      } catch (Exception e) {
        log.debug("Couldn't write TFTP transfer {}: {}", t.name(), e.getMessage());
      }
    }
    return out;
  }

  /** The transfers in rows given one at a time; see {@link Tftp}. */
  static List<Transfer> tftpTransfers(List<String[]> rows, long maxBytes) {
    Tftp state = new Tftp(maxBytes);
    rows.forEach(state::accept);
    return state.transfers();
  }

  /** A client's address and port: a TFTP request's, then every block of its transfer. */
  record Endpoint(String ip, String port) {}

  /**
   * TFTP transfers rebuilt from rows in packet order. Each request names its file for the client
   * and starts a new transfer (a reused port isn't merged into the last one). Blocks join by number,
   * a retransmission once; past block 65535 the number wraps and the transfer goes on. A transfer
   * past {@code maxBytes} stops collecting and is dropped, so memory stays bounded.
   */
  static final class Tftp {
    private final long maxBytes;
    private final Map<Endpoint, String[]> requests = new HashMap<>(); // client → [file, opcode]
    private final Map<Endpoint, Integer> generation = new HashMap<>();
    private final Map<String, Acc> open = new LinkedHashMap<>();

    Tftp(long maxBytes) {
      this.maxBytes = maxBytes;
    }

    private static final class Acc {
      String name;
      String[] row;
      boolean read;
      final TreeMap<Long, byte[]> blocks = new TreeMap<>();
      long size;
      int last = -1;
      long offset;
      boolean dropped;
    }

    void accept(String[] r) {
      String op = r[0].trim();
      Endpoint src = new Endpoint(r[4], r[5]);
      Endpoint dst = new Endpoint(r[6], r[7]);
      if (op.equals("1") || op.equals("2")) {
        String file = op.equals("1") ? r[2] : r[3];
        if (!file.isBlank()) {
          requests.put(src, new String[] {file.trim(), op});
          generation.merge(src, 1, Integer::sum);
        }
        return;
      }
      if (!op.equals("3")) return;
      Integer block = port(r[1]);
      byte[] data = hex(r[8]);
      if (block == null || data == null) return;
      // A read's data goes to the client; a write's comes from it.
      Endpoint client = requests.containsKey(dst) ? dst : requests.containsKey(src) ? src : dst;
      String key = com.tracepcap.common.net.FlowKey.flowKey(r[4], port(r[5]), r[6], port(r[7]), "UDP")
          + "#" + generation.getOrDefault(client, 0);
      Acc a = open.computeIfAbsent(key, k -> {
        Acc n = new Acc();
        String[] req = requests.get(client);
        String named = !r[2].isBlank() ? r[2] : !r[3].isBlank() ? r[3] : null;
        n.name = named != null ? named.trim() : req != null ? req[0] : "tftp-transfer.bin";
        n.read = req == null || "1".equals(req[1]);
        n.row = r;
        return n;
      });
      if (a.dropped) return;
      if (a.last > 60_000 && block < 1_000) a.offset += 65_536; // the block number wrapped
      long seq = a.offset + block;
      if (block > a.last || a.offset > 0) a.last = block;
      if (a.blocks.containsKey(seq)) return; // a retransmission
      a.size += data.length;
      if (a.size > maxBytes) {
        a.dropped = true;
        a.blocks.clear();
        return;
      }
      a.blocks.put(seq, data);
    }

    List<Transfer> transfers() {
      List<Transfer> out = new ArrayList<>();
      for (Acc a : open.values()) {
        if (a.dropped || a.blocks.isEmpty()) continue;
        ByteArrayOutputStream all = new ByteArrayOutputStream();
        a.blocks.values().forEach(all::writeBytes);
        String[] r = a.row;
        out.add(new Transfer(baseName(a.name), r[4], port(r[5]), r[6], port(r[7]), a.read, all.toByteArray()));
      }
      return out;
    }
  }

  // ── helpers ───────────────────────────────────────────────────────────────

  /**
   * Runs one {@code --export-objects} kind into {@code dir}; false when tshark couldn't start. Its
   * output is discarded, so the timeout is a real limit: a stalled tshark is killed.
   */
  private static boolean export(File pcap, String kind, File dir) {
    try {
      Process p = new ProcessBuilder("tshark", "-r", pcap.getAbsolutePath(), "-q",
          "--export-objects", kind + "," + dir.getAbsolutePath())
          .redirectOutput(ProcessBuilder.Redirect.DISCARD).redirectError(ProcessBuilder.Redirect.DISCARD).start();
      if (!p.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
        p.destroyForcibly();
        log.warn("tshark --export-objects {} timed out after {}s", kind, TIMEOUT_SECONDS);
      }
      return true;
    } catch (Exception e) {
      log.warn("tshark --export-objects {} failed: {}", kind, e.getMessage());
      return false;
    }
  }

  /**
   * One field pass, each row given in turn with IPv6 folded into the IPv4 slots. tshark writes to a
   * temporary file, so the timeout is a real limit, and the rows are then read one at a time.
   */
  private static void forEachRow(File pcap, String filter, String[] fields, java.util.function.Consumer<String[]> each) {
    File out = null;
    try {
      out = File.createTempFile("tshark-fields-", ".tsv");
      List<String> cmd = TsharkFields.command(fields, "tshark", "-r", pcap.getAbsolutePath(), "-Y", filter,
          "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f");
      Process p = new ProcessBuilder(cmd).redirectOutput(out).redirectError(ProcessBuilder.Redirect.DISCARD).start();
      if (!p.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) {
        p.destroyForcibly();
        log.warn("tshark pass '{}' timed out after {}s", filter, TIMEOUT_SECONDS);
        return;
      }
      try (BufferedReader br = java.nio.file.Files.newBufferedReader(out.toPath(), StandardCharsets.UTF_8)) {
        String line;
        while ((line = br.readLine()) != null) {
          String[] row = TsharkFields.fold(line.split("\t", -1), fields);
          if (row.length >= fields.length) each.accept(row);
        }
      }
    } catch (Exception e) {
      log.debug("tshark pass '{}' failed: {}", filter, e.getMessage());
    } finally {
      if (out != null && !out.delete()) out.deleteOnExit();
    }
  }

  /** The last part of a path, by either separator. */
  static String baseName(String path) {
    String p = path.trim();
    int i = Math.max(p.lastIndexOf('\\'), p.lastIndexOf('/'));
    String b = i >= 0 ? p.substring(i + 1) : p;
    return b.isBlank() ? "file.bin" : b;
  }

  /** tshark's exported name with its %XX escapes undone ("%5cshare%5cx.exe" → "\share\x.exe"). */
  static String unescape(String name) {
    try {
      return URLDecoder.decode(name.replace("+", "%2B"), StandardCharsets.UTF_8);
    } catch (IllegalArgumentException e) {
      return name;
    }
  }

  private static String join(String share, String path) {
    if (share.isBlank()) return path;
    String sep = share.endsWith("\\") || path.startsWith("\\") ? "" : "\\";
    return share + sep + path;
  }

  static byte[] hex(String s) {
    if (s == null) return null;
    String h = s.replaceAll("[^0-9a-fA-F]", "");
    if (h.isEmpty() || h.length() % 2 != 0) return null;
    byte[] out = new byte[h.length() / 2];
    for (int i = 0; i < out.length; i++) out[i] = (byte) Integer.parseInt(h.substring(2 * i, 2 * i + 2), 16);
    return out;
  }

  private static Integer port(String s) {
    try {
      return s == null || s.isBlank() ? null : Integer.valueOf(s.trim());
    } catch (NumberFormatException e) {
      return null;
    }
  }

  private static String sanitize(String name) {
    return name.replaceAll("[/\\\\:*?\"<>|]", "_");
  }

  private static byte[] readAtMost(InputStream in, long max) throws java.io.IOException {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] buf = new byte[8192];
    int n;
    while ((n = in.read(buf)) > 0) {
      out.write(buf, 0, n);
      if (out.size() >= max) break;
    }
    return out.toByteArray();
  }

}
