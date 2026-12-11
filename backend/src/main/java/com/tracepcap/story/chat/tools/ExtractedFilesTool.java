package com.tracepcap.story.chat.tools;

import com.fasterxml.jackson.databind.JsonNode;
import com.tracepcap.extraction.spi.ExtractedFileLookup;
import com.tracepcap.extraction.spi.ExtractedFileLookup.ExtractedFileFacts;
import com.tracepcap.story.chat.ChatTool;
import com.tracepcap.story.service.LlmToolSpec;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

/**
 * Files carried in the capture's traffic (#624): name, type, size, hash, how they were found and
 * where from. Read-only, from what file extraction kept; never the file's contents.
 */
@Component
@RequiredArgsConstructor
class ExtractedFilesTool implements ChatTool {

  private final ExtractedFileLookup files;

  public String name() { return "extracted_files"; }
  public String label() { return "Files transferred"; }
  public String summary() { return "files carried in the traffic"; }
  public String example() { return "Were any executables downloaded?"; }

  public LlmToolSpec spec() {
    return new LlmToolSpec(name(),
        "Files carried in this capture's traffic, from file extraction: the name, MIME type,"
            + " size, SHA-256, the URL it came from when known, and how it was found (foundBy:"
            + " 'tshark_http' a real HTTP transfer, server to client; 'tshark_smb' a file copied over"
            + " a Windows share, either way; 'tshark_imf' an email, as sent or received;"
            + " 'email_attachment' a file attached to one; 'tftp_reassembly' a TFTP read or write;"
            + " 'magic_bytes' bytes in a raw stream that looked like a file, which may be wrong)."
            + " stored=false: seen but not kept"
            + " (over the size limit, say), so there is no hash. Never the file's contents. Empty"
            + " when extraction was off.",
        LlmToolSpec.schema()
            .property("name", "string", "Part of the file name, e.g. '.exe'.")
            .property("mimeType", "string", "Part of the MIME type, e.g. 'application/x-dosexec'.")
            .property("transfersOnly", "boolean", "True for only real transfers, not byte-pattern guesses.")
            .property("limit", "integer", "How many to return (default 20, at most 60).")
            .build());
  }

  public Result run(ChatToolContext ctx, JsonNode args) {
    String name = lower(ToolArgs.text(args, "name"));
    String mime = lower(ToolArgs.text(args, "mimeType"));
    boolean transfersOnly = Boolean.TRUE.equals(ToolArgs.bool(args, "transfersOnly"));
    int limit = ToolArgs.limit(args, 20, 60);
    List<Map<String, Object>> rows = new ArrayList<>();
    int total = 0;
    long bytes = 0;
    for (ExtractedFileFacts f : files.extractedFiles(ctx.fileId())) {
      if (name != null && (f.filename() == null || !lower(f.filename()).contains(name))) continue;
      if (mime != null && (f.mimeType() == null || !lower(f.mimeType()).contains(mime))) continue;
      if (transfersOnly && !f.realTransfer()) continue;
      total++;
      if (f.size() != null) bytes += f.size();
      if (rows.size() >= limit) continue;
      Map<String, Object> r = new LinkedHashMap<>();
      r.put("name", f.filename());
      r.put("mimeType", f.mimeType());
      r.put("size", f.size());
      r.put("sha256", f.sha256());
      r.put("foundBy", f.method());
      if (f.skipped()) r.put("stored", false);
      if (f.sourceUrl() != null) r.put("url", f.sourceUrl());
      rows.add(r);
    }
    String summary = total == 0
        ? "no files" + (name != null || mime != null || transfersOnly ? " matching" : "")
        : total + (total == 1 ? " file, " : " files, ") + com.tracepcap.common.text.Humanize.bytes(bytes);
    return Result.of(summary, Map.of("total", total, "files", rows));
  }

  private static String lower(String s) {
    return s == null ? null : s.toLowerCase(Locale.ROOT);
  }
}
