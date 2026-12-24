package com.tracepcap.conversation.anonymise;

import com.tracepcap.common.exception.FieldValidationException;
import com.tracepcap.common.exception.ResourceNotFoundException;
import com.tracepcap.common.time.ServerTime;
import com.tracepcap.config.security.CurrentActor;
import com.tracepcap.file.entity.FileEntity;
import com.tracepcap.file.event.FileDeletedEvent;
import com.tracepcap.file.repository.FileRepository;
import com.tracepcap.file.service.StorageService;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.SecureRandom;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;

/**
 * Anonymised exports of a capture (#1485): created, then rewritten in the background, since the
 * whole file is read and written. The pcap goes to storage; the key and the mapping stay here.
 */
@Slf4j
@Service
public class AnonymisedExportService {

  static final String PENDING = "PENDING", RUNNING = "RUNNING", DONE = "DONE", FAILED = "FAILED";
  private static final String PREFIX = "anonymised/";
  private static final int MAPPING_BATCH = 1_000;

  private final JdbcTemplate jdbc;
  private final FileRepository files;
  private final StorageService storage;
  private final CurrentActor actor;
  private final Executor executor;
  private final com.tracepcap.conversation.service.ConversationFilterQuery filterQuery;
  private final com.tracepcap.conversation.service.ConversationQueryService conversations;
  private final SecureRandom random = new SecureRandom();

  public AnonymisedExportService(JdbcTemplate jdbc, FileRepository files, StorageService storage, CurrentActor actor,
      @Qualifier("anonymiseExecutor") Executor executor,
      com.tracepcap.conversation.service.ConversationFilterQuery filterQuery,
      com.tracepcap.conversation.service.ConversationQueryService conversations) {
    this.jdbc = jdbc;
    this.files = files;
    this.storage = storage;
    this.actor = actor;
    this.executor = executor;
    this.filterQuery = filterQuery;
    this.conversations = conversations;
  }

  public AnonymisedExportDto create(UUID fileId, CreateAnonymisedExportRequest request) {
    FileEntity file = files.findById(fileId).orElseThrow(() -> new ResourceNotFoundException("File not found: " + fileId));
    Map<String, String> errors = new LinkedHashMap<>();
    Set<String> keep = new TreeSet<>();
    for (String p : request.keepPayload() == null ? List.<String>of() : request.keepPayload()) {
      String protocol = p == null ? "" : p.trim().toLowerCase(Locale.ROOT);
      if (!PcapAnonymiser.PROTOCOLS.contains(protocol)) errors.put("keepPayload", "Only dns and http payloads can be kept");
      else keep.add(protocol);
    }
    byte[] key;
    if (request.key() == null || request.key().isBlank()) {
      key = new byte[32];
      random.nextBytes(key);
    } else {
      key = parseKey(request.key().trim());
      if (key == null) errors.put("key", "A key is 64 hex characters, as an earlier export showed it");
    }
    String query = request.filterQuery() == null || request.filterQuery().isBlank() ? null : request.filterQuery().trim();
    if (query != null) {
      try {
        com.tracepcap.conversation.service.ConversationFilterQuery.parse(query);
      } catch (IllegalArgumentException e) {
        errors.put("filterQuery", e.getMessage());
      }
      if (query.length() > 4000) errors.put("filterQuery", "Too many filters to keep with an export");
    }
    if (!errors.isEmpty()) throw new FieldValidationException("The export can't be made as asked", errors);
    if (file.getStatus() != FileEntity.FileStatus.COMPLETED) {
      throw new IllegalArgumentException("The capture isn't analysed yet; export it when it is");
    }

    UUID id = UUID.randomUUID();
    String keyHex = HexFormat.of().formatHex(key);
    jdbc.update(
        "INSERT INTO anonymised_exports (id, file_id, created_by, created_at, status, keep_vendor_prefix, keep_payload,"
            + " key_hex, filter_query) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        id, fileId, actor.username(), Timestamp.valueOf(ServerTime.of(Instant.now())), PENDING,
        request.keepVendorPrefix(), String.join(",", keep), keyHex, query);
    try {
      executor.execute(() -> run(id));
    } catch (RejectedExecutionException e) {
      fail(id, "Too many exports are waiting; try again in a few minutes");
    }
    AnonymisedExportDto made = get(id);
    return withKey(made, keyHex);
  }

  public List<AnonymisedExportDto> list(UUID fileId) {
    return jdbc.query("SELECT * FROM anonymised_exports WHERE file_id = ? ORDER BY created_at DESC",
        (rs, n) -> map(rs), fileId);
  }

  public AnonymisedExportDto get(UUID id) {
    return jdbc.query("SELECT * FROM anonymised_exports WHERE id = ?", (rs, n) -> map(rs), id).stream().findFirst()
        .orElseThrow(() -> new ResourceNotFoundException("Anonymised export not found: " + id));
  }

  /** The export's download name: the capture's, marked anonymised. */
  public String downloadName(UUID id) {
    AnonymisedExportDto e = get(id);
    String name = files.findById(e.fileId()).map(FileEntity::getFileName).orElse("capture");
    int dot = name.lastIndexOf('.');
    return (dot > 0 ? name.substring(0, dot) : name).replaceAll("[^A-Za-z0-9._-]", "_") + "-anonymised.pcap";
  }

  public void download(UUID id, OutputStream out) throws IOException {
    String path = readyPath(id);
    try (InputStream in = storage.downloadFile(path)) {
      in.transferTo(out);
    }
  }

  /** What each address, MAC and name label became, as CSV: the mapping that stays with us. */
  public void mapping(UUID id, OutputStream out) {
    readyPath(id);
    PrintWriter w = new PrintWriter(new java.io.OutputStreamWriter(out, StandardCharsets.UTF_8));
    w.println("kind,original,replacement");
    jdbc.query("SELECT kind, original, replacement FROM anonymised_export_mappings WHERE export_id = ?"
            + " ORDER BY kind, original",
        rs -> {
          w.println(rs.getString(1) + "," + csv(rs.getString(2)) + "," + csv(rs.getString(3)));
        }, id);
    w.flush();
  }

  /**
   * The exported conversations as CSV, under the export's own mapping (#1485): the same addresses,
   * MACs and names the pcap has, so the two agree. What it names that the pcap didn't is added to
   * the mapping. Certificates and user agents are left out: they name people and places.
   */
  public void conversationsCsv(UUID id, OutputStream out) {
    readyPath(id);
    Map<String, Object> row = jdbc.queryForMap("SELECT * FROM anonymised_exports WHERE id = ?", id);
    UUID fileId = (UUID) row.get("file_id");
    String query = (String) row.get("filter_query");
    var params = query == null || query.isBlank() ? null : filterQuery.fromQuery(fileId, query);
    String keep = (String) row.get("keep_payload");
    var anonymiser = new PcapAnonymiser(HexFormat.of().parseHex((String) row.get("key_hex")),
        new PcapAnonymiser.Options((Boolean) row.get("keep_vendor_prefix"),
            keep == null || keep.isBlank() ? Set.of() : Set.of(keep.split(","))));
    PrintWriter w = new PrintWriter(new java.io.OutputStreamWriter(out, StandardCharsets.UTF_8));
    w.println("srcIp,srcPort,srcMac,dstIp,dstPort,dstMac,protocol,dissectedProtocol,app,category,hostname,outcome,"
        + "packets,bytes,bytesSent,bytesReceived,startTime,endTime");
    for (var c : conversations.getConversationsForExport(fileId, params)) {
      w.println(String.join(",", csv(anonymiser.addressText(c.getSrcIp())), num(c.getSrcPort()),
          csv(anonymiser.macText(c.getSrcMac())), csv(anonymiser.addressText(c.getDstIp())), num(c.getDstPort()),
          csv(anonymiser.macText(c.getDstMac())), csv(c.getProtocol()), csv(c.getTsharkProtocol()),
          csv(c.getAppName()), csv(c.getCategory()), csv(anonymiser.nameText(c.getHostname())),
          csv(c.getConnectionOutcome()), num(c.getPacketCount()), num(c.getTotalBytes()), num(c.getBytesSrcToDst()),
          num(c.getBytesDstToSrc()), csv(time(c.getStartTime())), csv(time(c.getEndTime()))));
    }
    w.flush();
    var learned = anonymiser.result();
    saveMapping(id, "address", learned.addresses());
    saveMapping(id, "mac", learned.macs());
    saveMapping(id, "label", learned.labels());
  }

  private static String num(Number n) {
    return n == null ? "" : n.toString();
  }

  private static String time(Object at) {
    if (at == null) return null;
    if (at instanceof java.time.LocalDateTime t) return ServerTime.iso(t, java.time.ZoneOffset.UTC);
    return at.toString();
  }

  public void delete(UUID id) {
    AnonymisedExportDto e = get(id);
    String path = jdbc.queryForObject("SELECT object_path FROM anonymised_exports WHERE id = ?", String.class, id);
    if (path != null) storage.deleteFile(path);
    jdbc.update("DELETE FROM anonymised_exports WHERE id = ?", e.id());
  }

  /** A capture's exports go with it: the rows by cascade, the files here. */
  @EventListener
  public void onFileDeleted(FileDeletedEvent event) {
    try {
      storage.deleteByPrefix(PREFIX + event.getFileId() + "/");
    } catch (RuntimeException e) {
      log.warn("Couldn't delete the anonymised exports of {}: {}", event.getFileId(), e.getMessage());
    }
  }

  /** An export a restart stopped never finishes: say so, rather than leave it running forever. */
  @EventListener(ApplicationReadyEvent.class)
  public void failInterrupted() {
    int n = jdbc.update("UPDATE anonymised_exports SET status = ?, error = ?, finished_at = ? WHERE status IN (?, ?)"
            + " AND created_at < ?",
        FAILED, "Stopped by a restart; start it again", Timestamp.valueOf(ServerTime.of(Instant.now())), PENDING,
        RUNNING, Timestamp.valueOf(ServerTime.of(Instant.now()).minusMinutes(1)));
    if (n > 0) log.info("Marked {} interrupted anonymised export(s) failed", n);
  }

  void run(UUID id) {
    File source = null, classic = null, output = null;
    try {
      jdbc.update("UPDATE anonymised_exports SET status = ? WHERE id = ?", RUNNING, id);
      Map<String, Object> row = jdbc.queryForMap("SELECT * FROM anonymised_exports WHERE id = ?", id);
      UUID fileId = (UUID) row.get("file_id");
      FileEntity file = files.findById(fileId).orElseThrow(() -> new IOException("The capture is gone"));
      source = File.createTempFile("anon-src-", ".cap");
      classic = File.createTempFile("anon-pcap-", ".pcap");
      output = File.createTempFile("anon-out-", ".pcap");
      String query = (String) row.get("filter_query");
      if (query == null || query.isBlank()) {
        storage.downloadFileToLocal(file.getMinioPath(), source);
      } else {
        // What the conversations page showed: cut by the same filters as its PCAP export.
        try (OutputStream out = Files.newOutputStream(source.toPath())) {
          conversations.exportConversationsAsPcap(fileId, filterQuery.fromQuery(fileId, query), out);
        }
      }
      toClassicPcap(source, classic);

      String keep = (String) row.get("keep_payload");
      var options = new PcapAnonymiser.Options((Boolean) row.get("keep_vendor_prefix"),
          keep == null || keep.isBlank() ? Set.of() : Set.of(keep.split(",")));
      byte[] key = HexFormat.of().parseHex((String) row.get("key_hex"));
      PcapAnonymiser.Result result;
      try (InputStream in = new BufferedInputStream(Files.newInputStream(classic.toPath()));
          OutputStream out = new BufferedOutputStream(Files.newOutputStream(output.toPath()))) {
        result = new PcapAnonymiser(key, options).rewrite(in, out);
      }
      String path = PREFIX + fileId + "/" + id + ".pcap";
      storage.uploadFile(output, path, "application/vnd.tcpdump.pcap");
      saveMapping(id, "address", result.addresses());
      saveMapping(id, "mac", result.macs());
      saveMapping(id, "label", result.labels());
      jdbc.update("UPDATE anonymised_exports SET status = ?, object_path = ?, packet_count = ?, address_count = ?,"
              + " mac_count = ?, name_count = ?, finished_at = ? WHERE id = ?",
          DONE, path, result.packets(), result.addresses().size(), result.macs().size(), result.labels().size(),
          Timestamp.valueOf(ServerTime.of(Instant.now())), id);
      log.info("Anonymised export {} done: {} packets, {} addresses, {} MACs", id, result.packets(),
          result.addresses().size(), result.macs().size());
    } catch (PcapAnonymiser.UnsupportedCaptureException e) {
      fail(id, e.getMessage());
    } catch (Exception e) {
      log.warn("Anonymised export {} failed", id, e);
      fail(id, "The export failed: " + e.getMessage());
    } finally {
      for (File f : Arrays.asList(source, classic, output)) {
        if (f != null && !f.delete()) f.deleteOnExit();
      }
    }
  }

  /** pcapng and the rest to classic pcap, which the rewriter reads; one link type only. */
  private static void toClassicPcap(File in, File out) throws IOException, InterruptedException {
    Process p = new ProcessBuilder("editcap", "-F", "pcap", in.getAbsolutePath(), out.getAbsolutePath())
        .redirectErrorStream(true).start();
    String said = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8).trim();
    if (!p.waitFor(10, TimeUnit.MINUTES)) {
      p.destroyForcibly();
      throw new IOException("Converting the capture took too long");
    }
    if (p.exitValue() != 0) {
      throw new PcapAnonymiser.UnsupportedCaptureException(
          "This capture can't be written as one pcap (it may mix link types)"
              + (said.isEmpty() ? "" : ": " + said.lines().findFirst().orElse("")));
    }
  }

  private void saveMapping(UUID id, String kind, Map<String, String> mapping) {
    List<Object[]> batch = new ArrayList<>(MAPPING_BATCH);
    for (var e : mapping.entrySet()) {
      batch.add(new Object[] {id, kind, cut(e.getKey()), cut(e.getValue())});
      if (batch.size() == MAPPING_BATCH) {
        insert(batch);
        batch.clear();
      }
    }
    if (!batch.isEmpty()) insert(batch);
  }

  private void insert(List<Object[]> batch) {
    jdbc.batchUpdate("INSERT INTO anonymised_export_mappings (export_id, kind, original, replacement)"
        + " VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING", batch);
  }

  private String readyPath(UUID id) {
    get(id);
    String path = jdbc.queryForObject("SELECT object_path FROM anonymised_exports WHERE id = ? AND status = ?",
        String.class, id, DONE);
    if (path == null) throw new IllegalArgumentException("This export isn't ready");
    return path;
  }

  private void fail(UUID id, String error) {
    jdbc.update("UPDATE anonymised_exports SET status = ?, error = ?, finished_at = ? WHERE id = ?", FAILED,
        error.length() > 500 ? error.substring(0, 500) : error, Timestamp.valueOf(ServerTime.of(Instant.now())), id);
  }

  private static byte[] parseKey(String hex) {
    if (!hex.matches("[0-9a-fA-F]{64}")) return null;
    return HexFormat.of().parseHex(hex);
  }

  private static String cut(String s) {
    return s.length() > 255 ? s.substring(0, 255) : s;
  }

  private static String csv(String s) {
    if (s == null) return "";
    return s.contains(",") || s.contains("\n") || s.contains("\"") ? "\"" + s.replace("\"", "\"\"") + "\"" : s;
  }

  private static Instant instant(Timestamp t) {
    return t == null ? null : ServerTime.toInstant(t.toLocalDateTime());
  }

  private static Long longOrNull(java.sql.ResultSet rs, String col) throws java.sql.SQLException {
    long v = rs.getLong(col);
    return rs.wasNull() ? null : v;
  }

  private static Integer intOrNull(java.sql.ResultSet rs, String col) throws java.sql.SQLException {
    int v = rs.getInt(col);
    return rs.wasNull() ? null : v;
  }

  private static AnonymisedExportDto map(java.sql.ResultSet rs) throws java.sql.SQLException {
    String keep = rs.getString("keep_payload");
    return new AnonymisedExportDto((UUID) rs.getObject("id"), (UUID) rs.getObject("file_id"), rs.getString("status"),
        rs.getBoolean("keep_vendor_prefix"), keep == null || keep.isBlank() ? List.of() : List.of(keep.split(",")),
        rs.getString("created_by"), instant(rs.getTimestamp("created_at")), instant(rs.getTimestamp("finished_at")),
        longOrNull(rs, "packet_count"), intOrNull(rs, "address_count"), intOrNull(rs, "mac_count"),
        intOrNull(rs, "name_count"), rs.getString("error"), rs.getString("filter_query"), null);
  }

  private static AnonymisedExportDto withKey(AnonymisedExportDto d, String key) {
    return new AnonymisedExportDto(d.id(), d.fileId(), d.status(), d.keepVendorPrefix(), d.keepPayload(), d.createdBy(),
        d.createdAt(), d.finishedAt(), d.packetCount(), d.addressCount(), d.macCount(), d.nameCount(), d.error(),
        d.filterQuery(), key);
  }
}
