package com.tracepcap.extraction.service;

import com.tracepcap.analysis.entity.ConversationEntity;
import com.tracepcap.analysis.spi.ConversationLookup;
import com.tracepcap.analysis.spi.ConversationLookup.ConversationFacts;
import com.tracepcap.analysis.spi.PacketLookup;
import com.tracepcap.analysis.spi.FileExtractionStage;
import com.tracepcap.extraction.entity.ExtractedFileEntity;
import com.tracepcap.extraction.repository.ExtractedFileRepository;
import com.tracepcap.file.entity.FileEntity;
import com.tracepcap.file.service.StorageService;
import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.util.*;
import java.util.stream.Collectors;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.tika.Tika;
import org.apache.tika.mime.MimeType;
import org.apache.tika.mime.MimeTypeException;
import org.apache.tika.mime.MimeTypes;
import org.springframework.stereotype.Service;

/**
 * Extracts files embedded in packet streams from a PCAP file.
 *
 * <p>Two strategies are used:
 *
 * <ol>
 *   <li>HTTP objects via {@code tshark --export-objects http}; SMB and email objects likewise, and
 *       TFTP transfers reassembled from their blocks (#1483), see {@link ProtocolObjects}
 *   <li>Raw TCP/UDP streams: conversations where packets had file-type detections are reconstructed
 *       and scanned for known magic-byte signatures.
 * </ol>
 */
@Slf4j
@Service
@RequiredArgsConstructor
public class FileExtractionService implements FileExtractionStage {

  /**
   * Maximum bytes buffered per raw stream during reassembly (200 MB). This is intentionally larger
   * than the configurable per-file size limit so that magic-byte scanning can still find files near
   * the end of a large stream, while preventing a single runaway stream from exhausting heap.
   */
  private static final int MAX_STREAM_BUFFER_BYTES = 200 * 1024 * 1024;

  /** Skipped-reason value written to DB when a file exceeds the per-file size limit. */
  private static final String REASON_EXCEEDS_SIZE_LIMIT = "exceeds_size_limit";

  /**
   * Maximum conversation IDs recorded per limit-hit warning. Bounds the size of the warning detail
   * stored on the file row (and rendered in the UI) when very large captures hit a limit.
   */
  private static final int MAX_RECORDED_CONV_IDS = 100;

  private static final Tika TIKA = new Tika();

  /** Tika MIME type repository — used to resolve file extensions from detected MIME strings. */
  private static final MimeTypes TIKA_MIME_REPO = MimeTypes.getDefaultMimeTypes();

  // -------------------------------------------------------------------------
  // Aho-Corasick automaton — built once at class load from MAGIC_PATTERNS
  // -------------------------------------------------------------------------

  /**
   * Known file-format magic byte sequences. Aho-Corasick finds their positions in a stream in one
   * O(n) pass; Tika then confirms each candidate. This replaces the old O(n/4) sliding-window
   * approach and reduces per-stream Tika calls from millions to O(actual matches).
   */
  private static final List<byte[]> MAGIC_PATTERNS = buildMagicPatterns();

  /**
   * Complete Aho-Corasick GOTO table: {@code AC_GOTO[state][byte] = nextState}. "Complete" means
   * failure-link logic is baked in — no −1 entries — so the search loop is a single array lookup
   * per byte with no branching.
   */
  private static final int[][] AC_GOTO;

  /**
   * Output function: {@code AC_OUTPUT[state]} is the index into {@link #MAGIC_PATTERNS} for a
   * terminal state, or −1 for non-terminal states.
   */
  private static final int[] AC_OUTPUT;

  static {
    int totalLen = MAGIC_PATTERNS.stream().mapToInt(p -> p.length).sum();
    int maxStates = totalLen + 1;

    int[][] gotoFn = new int[maxStates][256];
    int[] output = new int[maxStates];
    int[] fail = new int[maxStates];
    Arrays.fill(output, -1);
    for (int[] row : gotoFn) Arrays.fill(row, -1);

    // Phase 1 — insert all patterns into the trie
    int stateCount = 1; // 0 = root
    for (int pi = 0; pi < MAGIC_PATTERNS.size(); pi++) {
      byte[] pat = MAGIC_PATTERNS.get(pi);
      int cur = 0;
      for (byte b : pat) {
        int c = b & 0xFF;
        if (gotoFn[cur][c] == -1) gotoFn[cur][c] = stateCount++;
        cur = gotoFn[cur][c];
      }
      output[cur] = pi;
    }

    // Phase 2 — complete root (missing transitions → root) and BFS failure links
    for (int c = 0; c < 256; c++) {
      if (gotoFn[0][c] == -1) gotoFn[0][c] = 0;
    }
    Queue<Integer> q = new ArrayDeque<>();
    for (int c = 0; c < 256; c++) {
      int s = gotoFn[0][c];
      if (s != 0) {
        fail[s] = 0;
        q.add(s);
      }
    }
    while (!q.isEmpty()) {
      int r = q.poll();
      for (int c = 0; c < 256; c++) {
        int s = gotoFn[r][c];
        if (s == -1) {
          gotoFn[r][c] = gotoFn[fail[r]][c]; // complete: borrow from failure ancestor
        } else {
          fail[s] = gotoFn[fail[r]][c];
          if (output[s] == -1) output[s] = output[fail[s]]; // propagate suffix output
          q.add(s);
        }
      }
    }

    AC_GOTO = Arrays.copyOf(gotoFn, stateCount);
    AC_OUTPUT = Arrays.copyOf(output, stateCount);
  }

  // -------------------------------------------------------------------------
  // Magic byte scanning result
  // -------------------------------------------------------------------------

  /**
   * A confirmed magic-byte match within a byte stream.
   *
   * @param start byte offset where the file signature was detected
   * @param end byte offset of the end of the stream (file data ends here unless truncated)
   * @param mimeType MIME type string detected by Tika
   * @param ext file extension (without leading dot)
   */
  private record MagicMatch(int start, int end, String mimeType, String ext) {}

  /** Associates a tshark stream index with its transport protocol ("tcp" or "udp"). */
  private record StreamInfo(String transport, int index) {}

  @PersistenceContext private EntityManager entityManager;

  private final ExtractedFileRepository extractedFileRepository;
  private final ConversationLookup conversationLookup;
  private final PacketLookup packetLookup;
  private final StorageService storageService;
  private final ExtractionLimits limits;
  private final com.tracepcap.extraction.service.scan.FileScanService fileScanService;

  // -------------------------------------------------------------------------
  // Public entry point
  // -------------------------------------------------------------------------

  /**
   * Extracts files from the given PCAP and saves metadata to the database.
   *
   * <p>Runs after the analysis committed, in a transaction of its own that the caller ({@code
   * AnalysisService.analyzeFile}) opens (#1372). Extraction is optional: when it fails, only its own
   * writes roll back. It used to run inside the analysis's transaction, where any failed query marked
   * that transaction rollback-only and the caller's catch couldn't undo it, so the whole analysis
   * was lost.
   *
   * @param file the persisted FileEntity
   * @param tempPcapFile the PCAP on local disk (will not be deleted here)
   * @param savedConversationIds IDs of conversations already persisted to DB for this file
   */
  @Override
  public void extractFiles(FileEntity file, File tempPcapFile, List<UUID> savedConversationIds) {

    log.info("Starting file extraction for PCAP {}", file.getId());

    // Clear any limit-hit warnings from a previous extraction of this file so a fresh run that
    // no longer hits the limits doesn't leave stale warnings on the record.
    file.setExtractionMatchLimitConvIds(null);
    file.setExtractionConversationLimitSkippedCount(0);
    file.setExtractionConversationLimitSkippedIds(null);

    // Load all conversations once — shared by both extraction strategies
    List<ConversationFacts> allConvs = conversationLookup.conversationFactsByIds(savedConversationIds);

    // Conversations whose HTTP objects were exported properly: carving them again only finds the
    // same files' fragments.
    Set<UUID> httpCovered = new java.util.HashSet<>();
    try {
      httpCovered.addAll(extractHttpObjects(file, tempPcapFile, allConvs));
    } catch (Exception e) {
      log.warn("HTTP object extraction failed for {}: {}", file.getId(), e.getMessage());
    }

    try {
      httpCovered.addAll(extractProtocolObjects(file, tempPcapFile, allConvs));
    } catch (Exception e) {
      log.warn("SMB / email / TFTP extraction failed for {}: {}", file.getId(), e.getMessage());
    }

    try {
      extractFromRawStreams(file, tempPcapFile, allConvs, httpCovered);
    } catch (Exception e) {
      log.warn("Raw stream extraction failed for {}: {}", file.getId(), e.getMessage());
    }

    log.info("File extraction complete for PCAP {}", file.getId());
  }

  // -------------------------------------------------------------------------
  // HTTP export via tshark --export-objects
  // -------------------------------------------------------------------------

  private static final java.util.regex.Pattern ENCRYPTED =
      java.util.regex.Pattern.compile("TLS|SSL|QUIC|SSH|DTLS|WIREGUARD|OPENVPN|IPSEC|ESP");

  /** TLS, QUIC, SSH… by the dissector or nDPI, or a TLS handshake seen (a JA3 or a version). */
  static boolean isEncrypted(ConversationFacts c) {
    String tp = c.findings().tsharkProtocol();
    String app = c.findings().appName();
    if (tp != null && ENCRYPTED.matcher(tp.toUpperCase()).find()) return true;
    if (app != null && ENCRYPTED.matcher(app.toUpperCase()).find()) return true;
    return c.tls() != null && (c.tls().ja3Client() != null || c.tls().tlsVersion() != null);
  }

  /**
   * SMB and email objects, and TFTP transfers (#1483), each with where it came from; an email's
   * attachments are stored as their own files linked to it. Returns the conversations they came
   * from, so raw carving doesn't take the same files again.
   */
  private Set<UUID> extractProtocolObjects(FileEntity file, File pcap, List<ConversationFacts> convs) throws Exception {
    Set<UUID> covered = new java.util.HashSet<>();
    ProtocolObjects.Conversations lookup = (s, sp, d, dp) -> {
      ConversationFacts c = convs.isEmpty() ? null : findConvByEndpoints(convs, s, sp, d, dp);
      return c == null ? null : c.id();
    };
    long max = limits.maxFileSizeBytes();
    File tmp = Files.createTempDirectory("tshark-objects-").toFile();
    try {
      List<ProtocolObjects.Found> found = new ArrayList<>();
      for (String kind : List.of("smb", "imf", "tftp")) {
        File dir = new File(tmp, kind);
        if (!dir.mkdirs()) continue;
        found.addAll(switch (kind) {
          case "smb" -> ProtocolObjects.smb(pcap, dir, lookup);
          case "imf" -> ProtocolObjects.email(pcap, dir, lookup, max);
          default -> ProtocolObjects.tftp(pcap, dir, lookup, max);
        });
      }
      if (!found.isEmpty()) log.info("Exported {} SMB / email / TFTP object(s) from PCAP {}", found.size(), file.getId());
      for (ProtocolObjects.Found f : found) {
        try {
          if (f.conversationId() != null) covered.add(f.conversationId());
          UUID stored = processLocalFile(file, f.conversationId(), f.file(), f.method(), f.name(), null, f.detail(), null);
          for (ProtocolObjects.Attachment a : f.attachments()) {
            File att = new File(tmp, UUID.randomUUID() + ".att");
            Files.write(att.toPath(), a.data());
            processLocalFile(file, f.conversationId(), att, "email_attachment", a.name(), null,
                "Attachment of " + f.detail(), stored);
          }
        } catch (Exception e) {
          log.warn("Failed to store {} object {}: {}", f.method(), f.name(), e.getMessage());
        }
      }
    } finally {
      deleteDir(tmp);
    }
    return covered;
  }

  /** Exports HTTP objects; returns the conversations they came from. */
  private Set<UUID> extractHttpObjects(
      FileEntity file, File tempPcapFile, List<ConversationFacts> convs) throws Exception {
    Set<UUID> covered = new java.util.HashSet<>();
    File tmpDir = Files.createTempDirectory("tshark-http-").toFile();
    try {
      ProcessBuilder pb =
          new ProcessBuilder(
              "tshark",
              "-r",
              tempPcapFile.getAbsolutePath(),
              "--export-objects",
              "http," + tmpDir.getAbsolutePath());
      pb.redirectError(ProcessBuilder.Redirect.DISCARD);
      Process proc = pb.start();
      proc.getInputStream().transferTo(OutputStream.nullOutputStream());
      proc.waitFor(60, java.util.concurrent.TimeUnit.SECONDS);

      File[] files = tmpDir.listFiles();
      if (files == null || files.length == 0) {
        log.debug("No HTTP objects found in PCAP {}", file.getId());
        return covered;
      }

      log.info("tshark exported {} HTTP object(s) from PCAP {}", files.length, file.getId());

      // Build filename → (conversation, URL) via a second tshark pass, and URL → the file name the
      // server gave (Content-Disposition) via a third.
      Map<String, HttpOrigin> filenameToConvId =
          convs.isEmpty() ? new HashMap<>() : buildHttpFilenameConvMap(tempPcapFile, convs);
      Map<String, String> serverNames = contentDispositionNames(tempPcapFile);

      // Fallback: numbered variants like "xcms(1).asp" share the same TCP stream as "xcms.asp"
      // (tshark exports both POST request body and response body under the same basename).
      // If a file has a (N) suffix and its base variant is in the map, use the same conversation.
      for (File f : files) {
        if (!f.isFile()) continue;
        String name = f.getName();
        if (!filenameToConvId.containsKey(name)) {
          String base = stripNumberSuffix(name);
          if (base != null) {
            HttpOrigin fallback = filenameToConvId.get(base);
            if (fallback != null) filenameToConvId.put(name, fallback);
          }
        }
      }

      for (File f : files) {
        if (!f.isFile()) continue;
        try {
          HttpOrigin origin = filenameToConvId.get(f.getName());
          UUID convId = origin == null ? null : origin.conversationId();
          String url = origin == null ? null : origin.url();
          String shown = url == null ? null : serverNames.get(url);
          if (convId != null) covered.add(convId);
          processLocalFile(file, convId, f, "tshark_http", shown != null ? shown : f.getName(), url);
        } catch (Exception e) {
          log.warn("Failed to store HTTP object {}: {}", f.getName(), e.getMessage());
        }
      }
    } finally {
      deleteDir(tmpDir);
    }
    return covered;
  }

  /**
   * Runs a secondary tshark pass to correlate exported HTTP filenames with conversation IDs.
   *
   * <p>tshark names exported HTTP objects after the last path segment of the response URI,
   * appending {@code (N)} before the extension when the same basename appears multiple times (e.g.
   * {@code dagbok.html}, {@code dagbok(1).html}, {@code dagbok(2).html}). We replicate this
   * numbering by processing URIs in pcap order and tracking per-basename counts.
   *
   * @return map from tshark-exported filename → its conversation and full URL
   */
  private Map<String, HttpOrigin> buildHttpFilenameConvMap(
      File pcapFile, List<ConversationFacts> convs) {
    Map<String, HttpOrigin> result = new HashMap<>();
    // Must track counts in pcap order — LinkedHashMap preserves insertion order
    Map<String, Integer> basenameCount = new LinkedHashMap<>();
    try {
      // Use http.request (one entry per HTTP request) instead of http.response_for.uri
      // (which returns both request AND response packets, causing double-counting of basenames).
      // src = client, dst = server — bidirectional matching handles storage order.
      ProcessBuilder pb =
          new ProcessBuilder(
              "tshark",
              "-r",
              pcapFile.getAbsolutePath(),
              "-Y",
              "http.request",
              "-T",
              "fields",
              "-e",
              "http.request.uri",
              "-e",
              "ip.src",
              "-e",
              "ipv6.src",
              "-e",
              "tcp.srcport",
              "-e",
              "ip.dst",
              "-e",
              "ipv6.dst",
              "-e",
              "tcp.dstport",
              "-e",
              "http.host");
      pb.redirectError(ProcessBuilder.Redirect.DISCARD);
      Process proc = pb.start();

      try (BufferedReader br = new BufferedReader(new InputStreamReader(proc.getInputStream()))) {
        String line;
        while ((line = br.readLine()) != null) {
          String[] cols = line.split("\t", -1);
          if (cols.length < 7) continue;
          String uri = cols[0].trim();
          String srcIp = firstNonEmpty(cols[1], cols[2]);
          String srcPort = cols[3].trim();
          String dstIp = firstNonEmpty(cols[4], cols[5]);
          String dstPort = cols[6].trim();
          if (uri.isEmpty()) continue;

          // Derive basename and replicate tshark's (N) duplicate-numbering scheme
          String basename = uriToBasename(uri);
          int count = basenameCount.getOrDefault(basename, 0);
          basenameCount.put(basename, count + 1);
          String filename = count == 0 ? basename : addDuplicateSuffix(basename, count);

          if (srcIp == null || dstIp == null) continue;
          Integer sp = parsePort(srcPort);
          Integer dp = parsePort(dstPort);
          ConversationFacts conv = findConvByEndpoints(convs, srcIp, sp, dstIp, dp);
          String host = cols.length > 7 ? cols[7].trim() : "";
          String url = absoluteUrl(uri, host);
          if (conv != null || url != null) {
            result.put(filename, new HttpOrigin(conv == null ? null : conv.id(), url));
          }
        }
      }
      proc.waitFor(60, java.util.concurrent.TimeUnit.SECONDS);
    } catch (Exception e) {
      log.debug("HTTP filename→conv map build failed: {}", e.getMessage());
    }
    return result;
  }

  /**
   * Derives the base filename from an HTTP URI the same way tshark does: last path segment,
   * URL-decoded, with unsafe chars replaced by {@code _}. Returns {@code %2f} for root/empty paths
   * (matching tshark's observed behaviour).
   */
  /** Where an exported HTTP object came from: its conversation and full URL (either may be null). */
  record HttpOrigin(UUID conversationId, String url) {}

  /** "http://host/path?q" from a request's URI and Host header (the URI may already be absolute). */
  static String absoluteUrl(String uri, String host) {
    if (uri == null || uri.isBlank()) return null;
    if (uri.startsWith("http://") || uri.startsWith("https://")) return uri;
    if (host == null || host.isBlank()) return null;
    return "http://" + host + (uri.startsWith("/") ? uri : "/" + uri);
  }

  private static final java.util.regex.Pattern DISPOSITION_NAME =
      java.util.regex.Pattern.compile(
          "filename(\\*?)\\s*=\\s*(?:[A-Za-z0-9-]+'[^']*')?(?:\"([^\"]+)\"|([^;]+))",
          java.util.regex.Pattern.CASE_INSENSITIVE);

  /**
   * The file name in a Content-Disposition header ({@code attachment; filename="Invoice 1.zip"}),
   * percent-decoded for the RFC 5987 {@code filename*=} form (which wins when both are present),
   * with any path stripped; null when there is none.
   */
  static String dispositionFileName(String header) {
    if (header == null) return null;
    java.util.regex.Matcher m = DISPOSITION_NAME.matcher(header);
    String plain = null;
    String encoded = null;
    while (m.find()) {
      String v = (m.group(2) != null ? m.group(2) : m.group(3)).trim();
      if (!m.group(1).isEmpty()) {
        try {
          encoded = java.net.URLDecoder.decode(v.replace("+", "%2B"), StandardCharsets.UTF_8);
        } catch (Exception e) {
          encoded = v;
        }
      } else if (plain == null) {
        plain = v;
      }
    }
    String best = encoded != null ? encoded : plain;
    if (best == null) return null;
    best = best.substring(Math.max(best.lastIndexOf('/'), best.lastIndexOf('\\')) + 1).trim();
    return best.isEmpty() ? null : best;
  }

  /** URL → the file name its server gave in Content-Disposition, from one tshark pass. */
  private Map<String, String> contentDispositionNames(File pcapFile) {
    Map<String, String> out = new HashMap<>();
    try {
      ProcessBuilder pb =
          new ProcessBuilder(
              "tshark", "-r", pcapFile.getAbsolutePath(), "-Y", "http.content_disposition",
              "-T", "fields", "-e", "http.response_for.uri", "-e", "http.content_disposition");
      pb.redirectError(ProcessBuilder.Redirect.DISCARD);
      Process proc = pb.start();
      try (BufferedReader br = new BufferedReader(new InputStreamReader(proc.getInputStream()))) {
        String line;
        while ((line = br.readLine()) != null) {
          String[] cols = line.split("\t", -1);
          if (cols.length < 2 || cols[0].isBlank()) continue;
          String name = dispositionFileName(cols[1]);
          if (name != null) out.putIfAbsent(cols[0].trim(), name);
        }
      }
      proc.waitFor(60, java.util.concurrent.TimeUnit.SECONDS);
    } catch (Exception e) {
      log.debug("Content-Disposition pass failed: {}", e.getMessage());
    }
    return out;
  }

  /**
   * The file name tshark's {@code --export-objects http} gives a request's object, so an exported
   * file can be matched back to its conversation. tshark takes the last path component of the
   * <em>whole</em> request URI, query string included ({@code g_path_get_basename}), then
   * percent-encodes the characters a file name can't hold ({@code eo_massage_str}):
   * {@code /managements?a=1} → {@code managements%3fa=1}, {@code /fwlink/?LinkID=1} →
   * {@code %3fLinkID=1}, {@code /} → {@code %2f}, a proxy-style {@code http://host/} → {@code host}.
   * An earlier version stripped the query and URL-decoded, so every download with a query string
   * (58 of 166 across five training captures, including WarmCookie's ZIP) lost its conversation.
   */
  static String uriToBasename(String uri) {
    if (uri == null || uri.isEmpty()) return ".";
    // g_path_get_basename: strip trailing separators, then take what follows the last one.
    int end = uri.length();
    while (end > 0 && uri.charAt(end - 1) == '/') end--;
    if (end == 0) return "%2f";
    String trimmed = uri.substring(0, end);
    String base = trimmed.substring(trimmed.lastIndexOf('/') + 1);
    StringBuilder out = new StringBuilder(base.length());
    for (char c : base.toCharArray()) {
      if (c < 0x20 || "<>:\"/\\|?*".indexOf(c) >= 0) out.append(String.format("%%%02x", (int) c));
      else out.append(c);
    }
    return out.toString();
  }


  /**
   * Strips a tshark duplicate-numbering suffix from a filename. e.g. {@code "xcms(1).asp"} → {@code
   * "xcms.asp"}, {@code "dagbok(2).html"} → {@code "dagbok.html"}. Returns {@code null} if the
   * filename has no such suffix.
   */
  private static String stripNumberSuffix(String filename) {
    int dot = filename.lastIndexOf('.');
    String base = dot > 0 ? filename.substring(0, dot) : filename;
    String ext = dot > 0 ? filename.substring(dot) : "";
    int open = base.lastIndexOf('(');
    if (open <= 0 || !base.endsWith(")")) return null;
    String inner = base.substring(open + 1, base.length() - 1);
    try {
      Integer.parseInt(inner);
    } catch (NumberFormatException e) {
      return null;
    }
    return base.substring(0, open) + ext;
  }

  /**
   * Replicates tshark's duplicate-filename suffix: inserts {@code (N)} before the extension. e.g.
   * {@code addDuplicateSuffix("dagbok.html", 1)} → {@code "dagbok(1).html"}.
   */
  private static String addDuplicateSuffix(String basename, int n) {
    int dot = basename.lastIndexOf('.');
    if (dot > 0) {
      return basename.substring(0, dot) + "(" + n + ")" + basename.substring(dot);
    }
    return basename + "(" + n + ")";
  }

  /** Returns the first non-empty, non-null string from the arguments. */
  private static String firstNonEmpty(String a, String b) {
    if (a != null && !a.isBlank()) return a.trim();
    if (b != null && !b.isBlank()) return b.trim();
    return null;
  }

  private static Integer parsePort(String s) {
    if (s == null || s.isBlank()) return null;
    try {
      return Integer.parseInt(s.trim());
    } catch (NumberFormatException e) {
      return null;
    }
  }

  /** Finds a conversation matching the given endpoint pair (bidirectional). */
  private static ConversationFacts findConvByEndpoints(
      List<ConversationFacts> convs,
      String srcIp,
      Integer srcPort,
      String dstIp,
      Integer dstPort) {
    for (ConversationFacts c : convs) {
      boolean fwd =
          eq(c.flow().srcIp(), srcIp)
              && eq(c.flow().dstIp(), dstIp)
              && eq(c.flow().srcPort(), srcPort)
              && eq(c.flow().dstPort(), dstPort);
      boolean rev =
          eq(c.flow().srcIp(), dstIp)
              && eq(c.flow().dstIp(), srcIp)
              && eq(c.flow().srcPort(), dstPort)
              && eq(c.flow().dstPort(), srcPort);
      if (fwd || rev) return c;
    }
    return null;
  }

  private static boolean eq(Object a, Object b) {
    if (a == null && b == null) return true;
    if (a == null || b == null) return false;
    return a.equals(b);
  }

  // -------------------------------------------------------------------------
  // Raw stream extraction
  // -------------------------------------------------------------------------

  /**
   * Reconstructs non-HTTP TCP/UDP streams whose packets had file-type detections and scans them for
   * embedded files via magic-byte matching. Records on {@code file} which conversations hit the
   * per-stream match cap and how many streams were skipped by the conversation cap.
   */
  private void extractFromRawStreams(
      FileEntity file, File tempPcapFile, List<ConversationFacts> allConvs, Set<UUID> httpCovered) {

    if (allConvs.isEmpty()) return;

    List<UUID> allIds = allConvs.stream().map(ConversationFacts::id).toList();

    // Which conversations had packets with a detected file type?
    Set<UUID> convIdsWithFiles = packetLookup.conversationIdsWithDetectedFiles(allIds);

    if (convIdsWithFiles.isEmpty()) return;

    List<ConversationFacts> eligible =
        allConvs.stream()
            .filter(c -> convIdsWithFiles.contains(c.id()))
            .filter(
                c -> {
                  String tp = c.findings().tsharkProtocol();
                  return tp == null || !tp.toUpperCase().contains("HTTP");
                })
            // Already exported as HTTP objects: carving finds the same files' fragments again.
            .filter(c -> !httpCovered.contains(c.id()))
            // Encrypted: any "file" found in ciphertext is a coincidence of bytes.
            .filter(c -> !isEncrypted(c))
            .toList();

    if (eligible.size() > limits.getMaxStreamConversations()) {
      List<ConversationFacts> skipped =
          eligible.subList(limits.getMaxStreamConversations(), eligible.size());
      log.warn(
          "PCAP {} has {} non-HTTP streams with file-type hits — scanning only the first {} "
              + "(raise EXTRACTION_MAX_STREAM_CONVERSATIONS to scan more)",
          file.getId(),
          eligible.size(),
          limits.getMaxStreamConversations());
      file.setExtractionConversationLimitSkippedCount(skipped.size());
      file.setExtractionConversationLimitSkippedIds(joinConvIds(skipped));
    }

    List<ConversationFacts> candidates =
        eligible.stream().limit(limits.getMaxStreamConversations()).toList();

    if (candidates.isEmpty()) return;

    // Single tshark pass to resolve stream indices for all candidate conversations at once.
    Map<String, StreamInfo> streamIndexMap = buildStreamIndexMap(tempPcapFile);

    Map<ConversationFacts, StreamInfo> convStreamMap = new LinkedHashMap<>();
    for (ConversationFacts conv : candidates) {
      StreamInfo info =
          streamIndexMap.get(
              streamKey(conv.flow().srcIp(), conv.flow().srcPort(), conv.flow().dstIp(), conv.flow().dstPort()));
      if (info == null) {
        info =
            streamIndexMap.get(
                streamKey(
                    conv.flow().dstIp(), conv.flow().dstPort(),
                    conv.flow().srcIp(), conv.flow().srcPort()));
      }
      if (info != null) convStreamMap.put(conv, info);
    }

    if (convStreamMap.isEmpty()) return;

    Set<Integer> tcpIds = new HashSet<>(), udpIds = new HashSet<>();
    for (StreamInfo info : convStreamMap.values()) {
      ("tcp".equals(info.transport()) ? tcpIds : udpIds).add(info.index());
    }

    // Single tshark pass to read all required streams at once.
    Map<String, byte[]> streamData = readAllStreams(tempPcapFile, tcpIds, udpIds);

    List<ConversationFacts> matchCapped = new ArrayList<>();
    for (Map.Entry<ConversationFacts, StreamInfo> entry : convStreamMap.entrySet()) {
      ConversationFacts conv = entry.getKey();
      StreamInfo info = entry.getValue();
      byte[] streamBytes = streamData.get(info.transport() + ":" + info.index());
      if (streamBytes == null || streamBytes.length == 0) continue;
      try {
        if (processMagicMatches(file, conv, streamBytes)) matchCapped.add(conv);
      } catch (Exception e) {
        log.debug(
            "Stream extraction skipped for conversation {}: {}", conv.id(), e.getMessage());
      }
    }
    if (!matchCapped.isEmpty()) {
      file.setExtractionMatchLimitConvIds(joinConvIds(matchCapped));
    }
  }

  /**
   * Scans a single reassembled stream for embedded files.
   *
   * @return {@code true} if the per-stream match cap was reached (more files may exist)
   */
  private boolean processMagicMatches(
      FileEntity file, ConversationFacts conv, byte[] streamBytes) {
    List<MagicMatch> segments = findMagicMatches(streamBytes);
    boolean capReached = segments.size() >= limits.getMaxMatchesPerStream();
    if (capReached) {
      log.warn(
          "Raw stream for conversation {} hit the {}-file extraction cap — additional embedded "
              + "files may exist (raise EXTRACTION_MAX_MATCHES_PER_STREAM to extract more)",
          conv.id(),
          limits.getMaxMatchesPerStream());
    }
    for (MagicMatch seg : segments) {
      int start = seg.start();
      int end = seg.end();
      if (end <= start) continue;
      long segSize = (long) end - start;
      String ext = seg.ext();
      String name = "stream-" + conv.id().toString().substring(0, 8) + "-" + start + "." + ext;
      if (segSize > limits.maxFileSizeBytes()) {
        log.warn(
            "Skipping magic-byte extracted file {} ({} bytes) — exceeds {} MB limit",
            name,
            segSize,
            limits.getMaxFileSizeMb());
        recordSkippedFile(file, conv.id(), name, segSize, "magic_bytes");
        continue;
      }
      byte[] fileData = Arrays.copyOfRange(streamBytes, start, end);

      String sha256 = sha256Hex(fileData);
      if (extractedFileRepository.existsByFileIdAndSha256(file.getId(), sha256)) continue;

      String mime = detectMime(fileData);
      storeExtractedFile(file, conv.id(), fileData, name, mime, sha256, "magic_bytes", null, null, null);
    }
    return capReached;
  }

  /** Joins conversation IDs into a comma-separated string, capped to limit DB/UI bloat. */
  private static String joinConvIds(List<ConversationFacts> convs) {
    return convs.stream()
        .limit(MAX_RECORDED_CONV_IDS)
        .map(c -> c.id().toString())
        .collect(Collectors.joining(","));
  }

  // -------------------------------------------------------------------------
  // Batched stream index lookup — single tshark pass for all conversations
  // -------------------------------------------------------------------------

  /**
   * Reads the pcap once and builds a map from conversation-endpoint key to (transport,
   * streamIndex). Replaces the old per-conversation findStreamIndex calls.
   */
  private Map<String, StreamInfo> buildStreamIndexMap(File pcapFile) {
    Map<String, StreamInfo> map = new HashMap<>();
    try {
      ProcessBuilder pb =
          new ProcessBuilder(
              "tshark",
              "-r",
              pcapFile.getAbsolutePath(),
              "-T",
              "fields",
              "-E",
              "separator=|",
              "-e",
              "ip.src",
              "-e",
              "ip.dst",
              "-e",
              "ipv6.src",
              "-e",
              "ipv6.dst",
              "-e",
              "tcp.srcport",
              "-e",
              "tcp.dstport",
              "-e",
              "tcp.stream",
              "-e",
              "udp.srcport",
              "-e",
              "udp.dstport",
              "-e",
              "udp.stream");
      pb.redirectError(ProcessBuilder.Redirect.DISCARD);
      Process proc = pb.start();

      try (BufferedReader br = new BufferedReader(new InputStreamReader(proc.getInputStream()))) {
        String line;
        while ((line = br.readLine()) != null) {
          String[] f = line.split("\\|", -1);
          if (f.length < 10) continue;

          String srcIp = firstNonEmpty(f[0], f[2]);
          String dstIp = firstNonEmpty(f[1], f[3]);
          if (srcIp == null || dstIp == null) continue;

          // TCP
          if (!f[6].isEmpty()) {
            try {
              int idx = Integer.parseInt(f[6].split(",")[0].trim());
              putBoth(
                  map, srcIp, parsePort(f[4]), dstIp, parsePort(f[5]), new StreamInfo("tcp", idx));
            } catch (NumberFormatException ignored) {
            }
          }

          // UDP
          if (!f[9].isEmpty()) {
            try {
              int idx = Integer.parseInt(f[9].split(",")[0].trim());
              putBoth(
                  map, srcIp, parsePort(f[7]), dstIp, parsePort(f[8]), new StreamInfo("udp", idx));
            } catch (NumberFormatException ignored) {
            }
          }
        }
      }
      if (!proc.waitFor(120, java.util.concurrent.TimeUnit.SECONDS)) {
        proc.destroyForcibly();
      }
    } catch (Exception e) {
      log.warn("buildStreamIndexMap failed: {}", e.getMessage());
    }
    return map;
  }

  private static void putBoth(
      Map<String, StreamInfo> map,
      String srcIp,
      Integer srcPort,
      String dstIp,
      Integer dstPort,
      StreamInfo info) {
    map.putIfAbsent(streamKey(srcIp, srcPort, dstIp, dstPort), info);
    map.putIfAbsent(streamKey(dstIp, dstPort, srcIp, srcPort), info);
  }

  private static String streamKey(String ip1, Integer p1, String ip2, Integer p2) {
    return ip1 + ":" + p1 + "\u2192" + ip2 + ":" + p2;
  }

  // -------------------------------------------------------------------------
  // Batched stream reading — single tshark pass for all streams
  // -------------------------------------------------------------------------

  /**
   * Reads all requested TCP and UDP streams in one tshark invocation using multiple {@code -z
   * follow,<proto>,raw,<N>} arguments. Returns a map from "tcp:N" / "udp:N" to the reassembled raw
   * bytes for that stream.
   */
  private Map<String, byte[]> readAllStreams(
      File pcapFile, Set<Integer> tcpIds, Set<Integer> udpIds) {
    Map<String, byte[]> result = new HashMap<>();
    if (tcpIds.isEmpty() && udpIds.isEmpty()) return result;

    List<String> cmd = new ArrayList<>();
    cmd.add("tshark");
    cmd.add("-r");
    cmd.add(pcapFile.getAbsolutePath());
    cmd.add("-q");
    for (int idx : tcpIds) {
      cmd.add("-z");
      cmd.add("follow,tcp,raw," + idx);
    }
    for (int idx : udpIds) {
      cmd.add("-z");
      cmd.add("follow,udp,raw," + idx);
    }

    try {
      ProcessBuilder pb = new ProcessBuilder(cmd);
      pb.redirectError(ProcessBuilder.Redirect.DISCARD);
      Process proc = pb.start();

      String currentKey = null;
      ByteArrayOutputStream currentBuf = null;

      try (BufferedReader br = new BufferedReader(new InputStreamReader(proc.getInputStream()))) {
        String line;
        while ((line = br.readLine()) != null) {
          if (line.startsWith("=====")) {
            // Block delimiter — flush current stream if any
            if (currentKey != null && currentBuf != null) {
              result.put(currentKey, currentBuf.toByteArray());
            }
            currentKey = null;
            currentBuf = null;
          } else if (line.startsWith("Filter: tcp.stream eq ")) {
            currentKey = "tcp:" + line.substring("Filter: tcp.stream eq ".length()).trim();
            currentBuf = new ByteArrayOutputStream();
          } else if (line.startsWith("Filter: udp.stream eq ")) {
            currentKey = "udp:" + line.substring("Filter: udp.stream eq ".length()).trim();
            currentBuf = new ByteArrayOutputStream();
          } else if (currentBuf != null
              && !line.startsWith("Follow:")
              && !line.startsWith("Node ")) {
            String hexLine = line.stripLeading();
            if (!hexLine.isEmpty()) {
              byte[] chunk = hexToBytes(hexLine);
              if (chunk != null && currentBuf.size() + chunk.length <= MAX_STREAM_BUFFER_BYTES) {
                currentBuf.write(chunk);
              }
            }
          }
        }
        // Flush final stream (no trailing === in some tshark versions)
        if (currentKey != null && currentBuf != null) {
          result.put(currentKey, currentBuf.toByteArray());
        }
      }
      if (!proc.waitFor(300, java.util.concurrent.TimeUnit.SECONDS)) {
        proc.destroyForcibly();
      }
    } catch (Exception e) {
      log.warn("readAllStreams failed: {}", e.getMessage());
    }
    return result;
  }

  private static byte[] hexToBytes(String hex) {
    if (hex == null || hex.length() % 2 != 0) return null;
    for (char c : hex.toCharArray()) {
      if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
        return null;
    }
    byte[] out = new byte[hex.length() / 2];
    for (int i = 0; i < out.length; i++) {
      out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
    }
    return out;
  }

  // -------------------------------------------------------------------------
  // Magic byte scanning (Aho-Corasick + Tika confirmation)
  // -------------------------------------------------------------------------

  /**
   * Scans {@code data} for embedded files using Aho-Corasick to locate magic-byte candidates in one
   * O(n) pass, then confirms each with a single Tika call.
   *
   * <p>This replaces the old sliding-window approach (O(n/4) Tika calls) and reduces per-stream
   * Tika invocations from millions to O(actual magic-byte matches) — roughly 100–500× fewer calls
   * on large streams with few or no embedded files.
   */
  private List<MagicMatch> findMagicMatches(byte[] data) {
    List<MagicMatch> results = new ArrayList<>();
    int state = 0;
    int i = 0;
    while (i < data.length) {
      state = AC_GOTO[state][data[i] & 0xFF];
      i++;
      int pi = AC_OUTPUT[state];
      if (pi < 0) continue;

      int patLen = MAGIC_PATTERNS.get(pi).length;
      int start = i - patLen;
      if (start < 0) continue;

      // Tika confirmation — only called at actual magic-byte positions
      int windowEnd = Math.min(start + 32, data.length);
      String mime = detectMime(Arrays.copyOfRange(data, start, windowEnd));
      if ("application/octet-stream".equals(mime) || "text/plain".equals(mime)) continue;
      // Weak magic (ICO's 00 00 01 00, PCX's 0A ..) matches raw DNS / DHCP bytes, and Tika confirms
      // it from the same magic. Validate the header's structure before believing it (#1537).
      if (!structurallyPlausible(mime, data, start)) continue;

      String ext;
      try {
        MimeType mt = TIKA_MIME_REPO.forName(mime);
        ext = mt.getExtension();
        if (ext.startsWith(".")) ext = ext.substring(1);
      } catch (MimeTypeException e) {
        ext = mime.contains("/") ? mime.substring(mime.lastIndexOf('/') + 1) : "bin";
      }
      if (ext.isEmpty()) ext = "bin";

      results.add(new MagicMatch(start, data.length, mime, ext));
      if (results.size() >= limits.getMaxMatchesPerStream()) break;
      // Jump past this match's signature region to avoid re-detecting the same file body,
      // then reset the automaton so it starts fresh from the new position.
      i = start + 256;
      state = 0;
    }
    return results;
  }

  /**
   * A structural sanity check for file types whose magic is short and structureless, so Aho-Corasick
   * plus Tika alone match them inside unrelated protocol bytes (#1537). Types not listed here keep
   * their magic-plus-Tika result; the listed ones must also have a plausible header.
   */
  static boolean structurallyPlausible(String mime, byte[] data, int start) {
    if (mime.equals("image/vnd.microsoft.icon") || mime.equals("image/x-icon")) {
      return looksLikeIco(data, start);
    }
    if (mime.equals("image/vnd.zbrush.pcx") || mime.equals("image/x-pcx")) {
      return looksLikePcx(data, start);
    }
    return true;
  }

  /**
   * An ICO/CUR header: reserved 0, type 1 (icon) or 2 (cursor), a sane image count, and a first
   * directory entry whose image sits inside the stream. DNS and DHCP bytes that happen to start
   * {@code 00 00 01 00} don't satisfy this.
   */
  static boolean looksLikeIco(byte[] d, int o) {
    if (o + 6 > d.length || le16(d, o) != 0) return false;
    int type = le16(d, o + 2);
    int count = le16(d, o + 4);
    if ((type != 1 && type != 2) || count < 1 || count > 64) return false;
    int dirEnd = 6 + count * 16;
    if (o + dirEnd > d.length) return false;
    int e = o + 6; // the first directory entry
    if (d[e + 3] != 0) return false; // its reserved byte
    long size = le32(d, e + 8);
    long off = le32(d, e + 12);
    return size > 0 && off >= dirEnd && off + size <= (long) d.length - o;
  }

  /**
   * A PCX header: manufacturer 0x0A, one of the registered versions and RLE encoding, a sane bit
   * depth and plane count, its always-zero reserved byte, and a window of positive size. A real PCX
   * file has a full 128-byte header, so a candidate shorter than that isn't one. Checking this much
   * is what stops protocol bytes starting 0x0A (DHCP, DNS) being carved as a PCX (#1537).
   */
  static boolean looksLikePcx(byte[] d, int o) {
    if (o + 128 > d.length || (d[o] & 0xFF) != 0x0A) return false;
    int version = d[o + 1] & 0xFF;
    int encoding = d[o + 2] & 0xFF;
    int bpp = d[o + 3] & 0xFF;
    // Versions 2, 3 and 5 only — the magic patterns register just those (0A 02 / 0A 03 / 0A 05).
    if (version != 2 && version != 3 && version != 5) return false;
    if ((encoding != 0 && encoding != 1) || (bpp != 1 && bpp != 2 && bpp != 4 && bpp != 8)) return false;
    if (d[o + 64] != 0) return false; // the reserved byte
    int planes = d[o + 65] & 0xFF;
    if (planes != 1 && planes != 3 && planes != 4) return false;
    int xmin = le16(d, o + 4), ymin = le16(d, o + 6), xmax = le16(d, o + 8), ymax = le16(d, o + 10);
    return xmax > xmin && ymax > ymin && (xmax - xmin) < 32768 && (ymax - ymin) < 32768;
  }

  private static int le16(byte[] b, int at) {
    return (b[at] & 0xFF) | ((b[at + 1] & 0xFF) << 8);
  }

  private static long le32(byte[] b, int at) {
    return (b[at] & 0xFFL) | ((b[at + 1] & 0xFFL) << 8) | ((b[at + 2] & 0xFFL) << 16) | ((b[at + 3] & 0xFFL) << 24);
  }

  /**
   * Magic byte sequences searched by the Aho-Corasick automaton. Covers archives, documents,
   * images, audio/video, executables, crypto, and common text formats.
   */
  private static List<byte[]> buildMagicPatterns() {
    List<byte[]> p = new ArrayList<>();
    // Archives
    add(p, 0x50, 0x4B, 0x03, 0x04); // ZIP / OOXML / JAR / APK
    add(p, 0x50, 0x4B, 0x05, 0x06); // ZIP (empty)
    add(p, 0x50, 0x4B, 0x07, 0x08); // ZIP (spanned)
    add(p, 0x1F, 0x8B); // GZIP
    add(p, 0x42, 0x5A, 0x68); // BZIP2
    add(p, 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C); // 7-Zip
    add(p, 0x52, 0x61, 0x72, 0x21, 0x1A, 0x07); // RAR v4
    add(p, 0xFD, 0x37, 0x7A, 0x58, 0x5A, 0x00); // XZ
    add(p, 0x28, 0xB5, 0x2F, 0xFD); // Zstandard
    add(p, 0x60, 0xEA); // ARJ
    add(p, 0x30, 0x37, 0x30, 0x37, 0x30, 0x31); // CPIO new ASCII (070701)
    add(p, 0x30, 0x37, 0x30, 0x37, 0x30, 0x32); // CPIO new CRC  (070702)
    add(p, 0xC7, 0x71); // CPIO binary
    add(p, 0x71, 0xC7); // CPIO binary (BE)
    // Documents
    add(p, 0x25, 0x50, 0x44, 0x46); // PDF
    add(p, 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1); // OLE2 (DOC / XLS / PPT)
    add(p, 0x7B, 0x5C, 0x72, 0x74, 0x66); // RTF
    add(p, 0x25, 0x21); // PostScript
    // Images
    add(p, 0xFF, 0xD8, 0xFF); // JPEG
    add(p, 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A); // PNG
    add(p, 0x47, 0x49, 0x46, 0x38, 0x37, 0x61); // GIF87a
    add(p, 0x47, 0x49, 0x46, 0x38, 0x39, 0x61); // GIF89a
    add(p, 0x42, 0x4D); // BMP
    add(p, 0x49, 0x49, 0x2A, 0x00); // TIFF LE
    add(p, 0x4D, 0x4D, 0x00, 0x2A); // TIFF BE
    add(p, 0x52, 0x49, 0x46, 0x46); // RIFF (WAV / AVI / WebP)
    add(p, 0x00, 0x00, 0x01, 0x00); // ICO
    add(p, 0x0A, 0x05); // PCX v5
    add(p, 0x0A, 0x03); // PCX v3
    add(p, 0x0A, 0x02); // PCX v2
    add(p, 0x38, 0x42, 0x50, 0x53); // Photoshop PSD
    add(p, 0xFF, 0x0A); // JPEG XL codestream
    add(p, 0x00, 0x00, 0x00, 0x0C, 0x4A, 0x58, 0x4C, 0x20); // JPEG XL ISO box
    // Audio / Video
    add(p, 0xFF, 0xFB); // MP3 (MPEG-1 L3)
    add(p, 0xFF, 0xFA); // MP3 (MPEG-1 L3 protected)
    add(p, 0xFF, 0xF3); // MP3 (MPEG-2 L3)
    add(p, 0xFF, 0xF2); // MP3 (MPEG-2.5 L3)
    add(p, 0x49, 0x44, 0x33); // MP3 ID3 tag
    add(p, 0x0B, 0x77); // AC3 / Dolby Digital
    add(p, 0x66, 0x4C, 0x61, 0x43); // FLAC
    add(p, 0x4F, 0x67, 0x67, 0x53); // OGG
    add(p, 0x1A, 0x45, 0xDF, 0xA3); // MKV / WebM
    add(p, 0x4D, 0x54, 0x68, 0x64); // MIDI
    // Executables
    add(p, 0x7F, 0x45, 0x4C, 0x46); // ELF
    add(p, 0x4D, 0x5A); // PE (EXE / DLL)
    add(p, 0xCA, 0xFE, 0xBA, 0xBE); // Java class / Mach-O fat
    add(p, 0xCE, 0xFA, 0xED, 0xFE); // Mach-O 32-bit LE
    add(p, 0xCF, 0xFA, 0xED, 0xFE); // Mach-O 64-bit LE
    add(p, 0xFE, 0xED, 0xFA, 0xCE); // Mach-O 32-bit BE
    add(p, 0xFE, 0xED, 0xFA, 0xCF); // Mach-O 64-bit BE
    // Crypto / certificates
    add(p, 0x2D, 0x2D, 0x2D, 0x2D, 0x2D); // PEM (-----)
    add(p, 0x30, 0x82); // DER / ASN.1 / PKCS
    // Database
    add(
        p, 0x53, 0x51, 0x4C, 0x69, 0x74, 0x65, 0x20, 0x66, 0x6F, 0x72, 0x6D, 0x61, 0x74, 0x20, 0x33,
        0x00); // SQLite 3
    // Flash
    add(p, 0x46, 0x57, 0x53); // SWF (FWS)
    add(p, 0x43, 0x57, 0x53); // SWF compressed (CWS)
    add(p, 0x5A, 0x57, 0x53); // SWF LZMA (ZWS)
    // Text / markup
    add(p, 0x3C, 0x3F, 0x78, 0x6D, 0x6C); // <?xml
    add(p, 0x3C, 0x68, 0x74, 0x6D, 0x6C); // <html
    add(p, 0x3C, 0x48, 0x54, 0x4D, 0x4C); // <HTML
    add(p, 0x3C, 0x21, 0x44, 0x4F, 0x43, 0x54); // <!DOCTYPE
    return Collections.unmodifiableList(p);
  }

  /** Packs vararg ints into a {@code byte[]} and appends it to {@code list}. */
  private static void add(List<byte[]> list, int... bytes) {
    byte[] arr = new byte[bytes.length];
    for (int i = 0; i < bytes.length; i++) arr[i] = (byte) bytes[i];
    list.add(arr);
  }

  // -------------------------------------------------------------------------
  // File handling helpers
  // -------------------------------------------------------------------------

  private void processLocalFile(
      FileEntity file, UUID conversationId, File localFile, String method, String shownName, String sourceUrl)
      throws Exception {
    processLocalFile(file, conversationId, localFile, method, shownName, sourceUrl, null, null);
  }

  /**
   * Stores one file; returns its id, or the id of the file already stored with the same contents,
   * or null when it was skipped (empty, or over the size limit).
   *
   * @param detail where it came from beyond a URL (#1483); null for none
   * @param parentId the file it was inside (an attachment's email); null for none
   */
  private UUID processLocalFile(
      FileEntity file, UUID conversationId, File localFile, String method, String shownName, String sourceUrl,
      String detail, UUID parentId)
      throws Exception {
    long rawSize = localFile.length();
    if (rawSize == 0) return null;
    if (rawSize > limits.maxFileSizeBytes()) {
      log.warn(
          "Skipping extracted file {} ({} bytes) — exceeds {} MB limit",
          localFile.getName(),
          rawSize,
          limits.getMaxFileSizeMb());
      recordSkippedFile(file, conversationId, shownName, rawSize, method);
      return null;
    }
    byte[] data = Files.readAllBytes(localFile.toPath());
    String sha256 = sha256Hex(data);
    var existing = extractedFileRepository.findFirstByFileIdAndSha256(file.getId(), sha256);
    if (existing.isPresent()) return existing.get().getId();

    String mime = detectMime(data);
    return storeExtractedFile(file, conversationId, data, shownName, mime, sha256, method, sourceUrl, detail, parentId);
  }

  private UUID storeExtractedFile(
      FileEntity file,
      UUID conversationId,
      byte[] data,
      String filename,
      String mimeType,
      String sha256,
      String method,
      String sourceUrl,
      String detail,
      UUID parentId) {

    String minioPath =
        StorageService.extractedPrefix(file.getId()) + UUID.randomUUID() + "/" + sanitize(filename);

    storageService.uploadBytes(data, minioPath, mimeType);

    // Scan the bytes (hash list, ClamAV, …) and keep the strongest verdict (#1488).
    var outcome = fileScanService.scanAll(sha256, data);
    var scan = outcome.result();
    String scanVerdict = scan.verdict();
    String scanDetail = scan.detail();
    // Which setup judged it; null when a scanner couldn't answer, so the backfill retries it.
    String scannedWith = outcome.complete() ? fileScanService.signature().orElse(null) : null;
    if (scan.isMalicious()) {
      log.warn("Extracted file {} (sha256={}) flagged by a scan: {}", filename, sha256, scanDetail);
    }

    ExtractedFileEntity entity =
        ExtractedFileEntity.builder()
            .file(file)
            .conversationId(conversationId)
            .filename(filename)
            .mimeType(mimeType)
            .fileSize((long) data.length)
            .sha256(sha256)
            .minioPath(minioPath)
            .extractionMethod(method)
            .sourceUrl(sourceUrl == null || sourceUrl.length() <= 2000 ? sourceUrl : sourceUrl.substring(0, 2000))
            .sourceDetail(detail == null || detail.length() <= 1000 ? detail : detail.substring(0, 1000))
            .parentId(parentId)
            .scanVerdict(scanVerdict)
            .scanDetail(scan.storedDetail())
            .scannedWith(scannedWith)
            .build();

    extractedFileRepository.save(entity);
    log.info("Stored extracted file: {} ({} bytes, sha256={})", filename, data.length, sha256);
    return entity.getId();
  }

  private void recordSkippedFile(
      FileEntity file, UUID conversationId, String filename, long rawSize, String method) {
    ExtractedFileEntity entity =
        ExtractedFileEntity.builder()
            .file(file)
            .conversationId(conversationId)
            .filename(filename)
            .fileSize(rawSize)
            .extractionMethod(method)
            .skippedReason(REASON_EXCEEDS_SIZE_LIMIT)
            .build();

    extractedFileRepository.save(entity);
  }

  // -------------------------------------------------------------------------
  // Utility helpers
  // -------------------------------------------------------------------------

  private String detectMime(byte[] data) {
    try {
      return TIKA.detect(data);
    } catch (Exception e) {
      return "application/octet-stream";
    }
  }

  private static String sha256Hex(byte[] data) {
    try {
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      byte[] digest = md.digest(data);
      StringBuilder sb = new StringBuilder(64);
      for (byte b : digest) sb.append(String.format("%02x", b));
      return sb.toString();
    } catch (Exception e) {
      return "unknown";
    }
  }

  private static String sanitize(String name) {
    if (name == null || name.isBlank()) return "file.bin";
    return name.replaceAll("[/\\\\:*?\"<>|]", "_");
  }

  private static void deleteDir(File dir) {
    if (dir == null) return;
    File[] children = dir.listFiles();
    if (children != null) {
      for (File child : children) {
        if (child.isDirectory()) deleteDir(child);
        else child.delete();
      }
    }
    dir.delete();
  }
}
