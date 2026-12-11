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
import java.io.FileInputStream;
import java.io.InputStream;
import java.io.InputStreamReader;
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
    // A file's name → its share, path and conversation, from the requests that named it.
    Map<String, String[]> byName = new HashMap<>();
    for (String[] row : rows(pcap, "smb2.filename || smb.file", SMB_FIELDS)) {
      String path = !row[0].isBlank() ? row[0] : row[1];
      if (path.isBlank()) continue;
      byName.putIfAbsent(baseName(path).toLowerCase(Locale.ROOT), row);
    }
    List<Found> out = new ArrayList<>();
    for (File f : files) {
      String path = unescape(f.getName());
      String name = baseName(path);
      String[] row = byName.get(name.toLowerCase(Locale.ROOT));
      UUID conv = row == null ? null : convs.find(row[3], port(row[4]), row[5], port(row[6]));
      String share = row == null || row[2].isBlank() ? "" : row[2];
      String full = row == null ? path : (!row[0].isBlank() ? row[0] : row[1]);
      out.add(new Found(f, "tshark_smb", name, conv, "SMB " + join(share, full), List.of()));
    }
    return out;
  }

  // ── Email ──────────────────────────────────────────────────────────────────

  private static final String[] IMF_FIELDS = {"imf.subject", "ip.src", "tcp.srcport", "ip.dst", "tcp.dstport"};

  static List<Found> email(File pcap, File dir, Conversations convs, long maxBytes) {
    if (!export(pcap, "imf", dir)) return List.of();
    File[] files = dir.listFiles(File::isFile);
    if (files == null || files.length == 0) return List.of();
    Map<String, UUID> bySubject = new HashMap<>();
    for (String[] row : rows(pcap, "imf", IMF_FIELDS)) {
      UUID c = convs.find(row[1], port(row[2]), row[3], port(row[4]));
      if (c != null) bySubject.putIfAbsent(row[0].trim(), c);
    }
    List<Found> out = new ArrayList<>();
    for (File f : files) {
      Mail mail = parse(f, maxBytes);
      String detail = "Email" + (mail.from() != null ? " from " + mail.from() : "") + (mail.to() != null ? " to " + mail.to() : "")
          + (mail.subject() != null ? ": " + mail.subject() : "");
      UUID conv = mail.subject() == null ? null : bySubject.get(mail.subject().trim());
      out.add(new Found(f, "tshark_imf", f.getName(), conv, detail, mail.attachments()));
    }
    return out;
  }

  /** An email's headers and attachments. */
  record Mail(String from, String to, String subject, List<Attachment> attachments) {}

  /** Reads an .eml; a part with a file name is an attachment. Never throws: a bad mail has none. */
  static Mail parse(File eml, long maxBytes) {
    try (InputStream in = new FileInputStream(eml)) {
      MimeMessage m = new MimeMessage(Session.getInstance(new Properties()), in);
      String from = m.getFrom() == null || m.getFrom().length == 0 ? null : m.getFrom()[0].toString();
      String to = m.getAllRecipients() == null ? null
          : String.join(", ", java.util.Arrays.stream(m.getAllRecipients()).map(a -> a instanceof InternetAddress ia ? ia.toUnicodeString() : a.toString()).toList());
      List<Attachment> atts = new ArrayList<>();
      collect(m, atts, maxBytes, 0);
      return new Mail(from, to, m.getSubject(), atts);
    } catch (Exception e) {
      log.debug("Couldn't parse email {}: {}", eml.getName(), e.getMessage());
      return new Mail(null, null, null, List.of());
    }
  }

  private static void collect(Part p, List<Attachment> out, long maxBytes, int depth) throws Exception {
    if (depth > 10 || out.size() >= 100) return;
    Object content = p.getContent();
    if (content instanceof Multipart mp) {
      for (int i = 0; i < mp.getCount(); i++) {
        BodyPart part = mp.getBodyPart(i);
        collect(part, out, maxBytes, depth + 1);
      }
      return;
    }
    String name = p.getFileName();
    if (name == null) return;
    name = MimeUtility.decodeText(name);
    try (InputStream in = p.getInputStream()) {
      byte[] data = readAtMost(in, maxBytes + 1);
      if (data.length > 0 && data.length <= maxBytes) out.add(new Attachment(baseName(name), data));
    }
  }

  // ── TFTP ───────────────────────────────────────────────────────────────────

  private static final String[] TFTP_FIELDS = {"tftp.opcode", "tftp.block", "tftp.source_file", "tftp.destination_file",
      "ip.src", "udp.srcport", "ip.dst", "udp.dstport", "data.data"};

  /** A TFTP transfer reassembled from its data blocks. */
  record Transfer(String name, String senderIp, Integer senderPort, String receiverIp, Integer receiverPort,
      boolean read, byte[] data) {}

  static List<Found> tftp(File pcap, File dir, Conversations convs, long maxBytes) {
    List<Transfer> transfers = tftpTransfers(rows(pcap, "tftp", TFTP_FIELDS), maxBytes);
    List<Found> out = new ArrayList<>();
    int n = 0;
    for (Transfer t : transfers) {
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

  /**
   * The transfers in the TFTP rows: each request names its file for the client's address and port;
   * each data block joins its transfer by block number (a retransmission is kept once). A transfer
   * past {@code maxBytes} is dropped.
   */
  static List<Transfer> tftpTransfers(List<String[]> rows, long maxBytes) {
    Map<String, String[]> requests = new HashMap<>(); // client ip:port → [file, opcode]
    Map<String, TreeMap<Integer, byte[]>> blocks = new LinkedHashMap<>();
    Map<String, String[]> meta = new HashMap<>();
    for (String[] r : rows) {
      String op = r[0].trim();
      String src = r[4] + ":" + r[5];
      String dst = r[6] + ":" + r[7];
      if (op.equals("1") || op.equals("2")) {
        String file = op.equals("1") ? r[2] : r[3];
        if (!file.isBlank()) requests.put(src, new String[] {file.trim(), op});
      } else if (op.equals("3")) {
        Integer block = port(r[1]);
        byte[] data = hex(r[8]);
        if (block == null || data == null) continue;
        String key = src + ">" + dst;
        blocks.computeIfAbsent(key, k -> new TreeMap<>()).putIfAbsent(block, data);
        meta.putIfAbsent(key, r);
      }
    }
    List<Transfer> out = new ArrayList<>();
    blocks.forEach((key, byBlock) -> {
      String[] r = meta.get(key);
      String src = r[4] + ":" + r[5];
      String dst = r[6] + ":" + r[7];
      // A read's data goes to the client; a write's comes from it.
      String[] req = requests.get(dst) != null ? requests.get(dst) : requests.get(src);
      String named = !r[2].isBlank() ? r[2] : !r[3].isBlank() ? r[3] : null;
      String name = named != null ? named.trim() : req != null ? req[0] : "tftp-transfer.bin";
      boolean read = requests.get(dst) != null ? "1".equals(requests.get(dst)[1]) : req == null || "1".equals(req[1]);
      ByteArrayOutputStream all = new ByteArrayOutputStream();
      for (byte[] b : byBlock.values()) {
        if (all.size() + b.length > maxBytes) return;
        all.writeBytes(b);
      }
      if (all.size() > 0) out.add(new Transfer(baseName(name), r[4], port(r[5]), r[6], port(r[7]), read, all.toByteArray()));
    });
    return out;
  }

  // ── helpers ───────────────────────────────────────────────────────────────

  /** Runs one {@code --export-objects} kind into {@code dir}; false when tshark couldn't start. */
  private static boolean export(File pcap, String kind, File dir) {
    try {
      Process p = new ProcessBuilder("tshark", "-r", pcap.getAbsolutePath(), "-q",
          "--export-objects", kind + "," + dir.getAbsolutePath())
          .redirectErrorStream(true).start();
      p.getInputStream().transferTo(java.io.OutputStream.nullOutputStream());
      if (!p.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) p.destroyForcibly();
      return true;
    } catch (Exception e) {
      log.warn("tshark --export-objects {} failed: {}", kind, e.getMessage());
      return false;
    }
  }

  /** The rows of one field pass, IPv6 folded into the IPv4 slots. */
  private static List<String[]> rows(File pcap, String filter, String[] fields) {
    List<String[]> out = new ArrayList<>();
    try {
      List<String> cmd = TsharkFields.command(fields, "tshark", "-r", pcap.getAbsolutePath(), "-Y", filter,
          "-T", "fields", "-E", "separator=/t", "-E", "occurrence=f");
      Process p = new ProcessBuilder(cmd).redirectError(ProcessBuilder.Redirect.DISCARD).start();
      try (BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8))) {
        String line;
        while ((line = br.readLine()) != null) {
          String[] row = TsharkFields.fold(line.split("\t", -1), fields);
          if (row.length >= fields.length) out.add(row);
        }
      }
      if (!p.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS)) p.destroyForcibly();
    } catch (Exception e) {
      log.debug("tshark pass '{}' failed: {}", filter, e.getMessage());
    }
    return out;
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
