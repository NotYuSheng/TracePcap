package com.tracepcap.extraction.render;

import com.tracepcap.common.exception.ResourceNotFoundException;
import com.tracepcap.extraction.entity.ExtractedFileEntity;
import com.tracepcap.extraction.repository.ExtractedFileRepository;
import com.tracepcap.file.service.StorageService;
import jakarta.mail.BodyPart;
import jakarta.mail.Multipart;
import jakarta.mail.Part;
import jakarta.mail.Session;
import jakarta.mail.internet.MimeMessage;
import jakarta.mail.internet.MimeUtility;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import lombok.RequiredArgsConstructor;
import org.jsoup.nodes.Entities;
import org.springframework.stereotype.Service;

/**
 * Captured web pages and emails as they were shown (#1490), from the files the capture carried:
 * a page with its images and styles from the same capture, a message with its headers, body and
 * attachments. Everything goes through {@link CapturedHtml}, so nothing runs and nothing loads.
 */
@Service
@RequiredArgsConstructor
public class RenderedViewService {

  /** Bigger than this, a page or message isn't rendered: it's not a page anyone read. */
  static final int MAX_DOCUMENT_BYTES = 10 * 1024 * 1024;
  static final int MAX_RESOURCE_BYTES = 4 * 1024 * 1024;
  private static final Pattern CID = Pattern.compile("(?i)cid:([^\"'\\s>)]+)");

  private final ExtractedFileRepository extracted;
  private final StorageService storage;

  /** Whether this file is something this renders: an HTML page or an email. */
  public static String kindOf(ExtractedFileEntity f) {
    String mime = f.getMimeType() == null ? "" : f.getMimeType().toLowerCase(Locale.ROOT);
    String name = f.getFilename() == null ? "" : f.getFilename().toLowerCase(Locale.ROOT);
    // The message itself, not one of its attachments (they're extracted the same way, under it).
    boolean message = "tshark_imf".equals(f.getExtractionMethod()) && f.getParentId() == null;
    if (mime.equals("message/rfc822") || name.endsWith(".eml") || message) return "email";
    if (mime.equals("text/html") || mime.equals("application/xhtml+xml") || name.endsWith(".html")
        || name.endsWith(".htm")) {
      return "page";
    }
    return null;
  }

  public RenderedViewDto render(UUID fileId, UUID extractionId) {
    ExtractedFileEntity f = extracted.findById(extractionId)
        .filter(e -> e.getFile() != null && fileId.equals(e.getFile().getId()))
        .orElseThrow(() -> new ResourceNotFoundException("Extracted file not found: " + extractionId));
    String kind = kindOf(f);
    if (kind == null) throw new IllegalArgumentException("Only web pages and emails can be shown as rendered");
    if (f.getMinioPath() == null || f.getSkippedReason() != null) {
      throw new IllegalArgumentException("This file wasn't stored, so it can't be shown");
    }
    if (f.getFileSize() != null && f.getFileSize() > MAX_DOCUMENT_BYTES) {
      throw new IllegalArgumentException("This file is too large to show as rendered; download it instead");
    }
    byte[] bytes = read(f.getMinioPath(), MAX_DOCUMENT_BYTES);
    return kind.equals("page") ? page(f, bytes) : email(f, bytes);
  }

  private RenderedViewDto page(ExtractedFileEntity f, byte[] bytes) {
    Map<String, ExtractedFileEntity> byUrl = new HashMap<>();
    for (ExtractedFileEntity e : extracted.findByFileIdOrderByCreatedAtAsc(f.getFile().getId())) {
      if (e.getSourceUrl() == null || e.getMinioPath() == null || e.getSkippedReason() != null) continue;
      String url = CapturedHtml.absolute(null, e.getSourceUrl());
      if (url != null) byUrl.putIfAbsent(url, e);
    }
    var result = CapturedHtml.render(text(bytes), f.getSourceUrl(), url -> resource(byUrl, url));
    return new RenderedViewDto(f.getId(), "page", f.getSourceUrl() != null ? f.getSourceUrl() : f.getFilename(),
        f.getSourceUrl(), result.html(), result.inlined(), List.copyOf(result.missing()), List.of(), List.of());
  }

  private Optional<CapturedHtml.Resource> resource(Map<String, ExtractedFileEntity> byUrl, String url) {
    ExtractedFileEntity e = byUrl.get(url);
    if (e == null && url.contains("?")) e = byUrl.get(url.substring(0, url.indexOf('?')));
    if (e == null || (e.getFileSize() != null && e.getFileSize() > MAX_RESOURCE_BYTES)) return Optional.empty();
    try {
      return Optional.of(new CapturedHtml.Resource(read(e.getMinioPath(), MAX_RESOURCE_BYTES), mimeOf(e, url)));
    } catch (RuntimeException ex) {
      return Optional.empty();
    }
  }

  /** The stored type, corrected where the content sniffing can't tell (a stylesheet reads as text). */
  private static String mimeOf(ExtractedFileEntity e, String url) {
    String path = url.contains("?") ? url.substring(0, url.indexOf('?')) : url;
    String lower = path.toLowerCase(Locale.ROOT);
    if (lower.endsWith(".css")) return "text/css";
    if (lower.endsWith(".svg")) return "image/svg+xml";
    if (lower.endsWith(".woff2")) return "font/woff2";
    if (lower.endsWith(".woff")) return "font/woff";
    return e.getMimeType();
  }

  // ---- email

  private RenderedViewDto email(ExtractedFileEntity f, byte[] bytes) {
    MimeMessage message;
    try {
      message = new MimeMessage(Session.getInstance(new Properties()), new ByteArrayInputStream(bytes));
    } catch (Exception e) {
      throw new IllegalArgumentException("This email couldn't be read");
    }
    List<RenderedViewDto.Header> headers = new ArrayList<>();
    for (String name : List.of("From", "To", "Cc", "Date", "Subject")) {
      try {
        String[] values = message.getHeader(name);
        if (values == null) continue;
        for (String v : values) headers.add(new RenderedViewDto.Header(name, decode(v)));
      } catch (Exception ignored) {
        // a header that won't read is left out
      }
    }
    Parts parts = new Parts();
    try {
      walk(message, parts, 0);
    } catch (Exception e) {
      throw new IllegalArgumentException("This email couldn't be read");
    }
    String body;
    if (parts.html != null) {
      // Inline images by Content-ID become data: URIs; remote images (trackers) are dropped below.
      Matcher m = CID.matcher(parts.html);
      StringBuilder out = new StringBuilder();
      while (m.find()) {
        byte[] img = parts.inline.get(m.group(1));
        String mime = parts.inlineTypes.get(m.group(1));
        String rep = img == null ? "about:blank" : "data:" + mime + ";base64," + Base64.getEncoder().encodeToString(img);
        m.appendReplacement(out, Matcher.quoteReplacement(rep));
      }
      m.appendTail(out);
      body = out.toString();
    } else {
      String plain = parts.plain == null ? "" : parts.plain;
      body = "<pre style=\"white-space:pre-wrap;font-family:inherit\">" + Entities.escape(plain) + "</pre>";
    }
    var result = CapturedHtml.render(body, null, url -> Optional.empty());

    Map<String, UUID> children = new HashMap<>();
    for (ExtractedFileEntity c : extracted.findByFileIdOrderByCreatedAtAsc(f.getFile().getId())) {
      if (f.getId().equals(c.getParentId()) && c.getFilename() != null) children.putIfAbsent(c.getFilename(), c.getId());
    }
    List<RenderedViewDto.Attachment> attachments = parts.attachments.stream()
        .map(a -> new RenderedViewDto.Attachment(a.name(), a.mimeType(), a.size(), children.get(a.name())))
        .toList();
    String subject = headers.stream().filter(h -> h.name().equals("Subject")).map(RenderedViewDto.Header::value)
        .findFirst().orElse(f.getFilename());
    return new RenderedViewDto(f.getId(), "email", subject, null, result.html(), result.inlined(),
        List.copyOf(result.missing()), headers, attachments);
  }

  private static final class Parts {
    String html;
    String plain;
    final Map<String, byte[]> inline = new HashMap<>();
    final Map<String, String> inlineTypes = new HashMap<>();
    final List<RenderedViewDto.Attachment> attachments = new ArrayList<>();
  }

  private static void walk(Part part, Parts parts, int depth) throws Exception {
    if (depth > 20) return;
    String type = part.getContentType() == null ? "" : part.getContentType().toLowerCase(Locale.ROOT);
    if (part.isMimeType("multipart/*")) {
      Multipart mp = (Multipart) part.getContent();
      for (int i = 0; i < mp.getCount(); i++) walk(mp.getBodyPart(i), parts, depth + 1);
      return;
    }
    String name = part.getFileName() == null ? null : decode(part.getFileName());
    boolean attachment = Part.ATTACHMENT.equalsIgnoreCase(part.getDisposition()) || name != null;
    String[] cid = part instanceof BodyPart bp ? bp.getHeader("Content-ID") : null;
    if (cid != null && cid.length > 0 && type.startsWith("image/")) {
      String id = cid[0].replaceAll("[<>]", "").trim();
      byte[] data = partContent(part);
      parts.inline.put(id, data);
      parts.inlineTypes.put(id, type.split(";")[0].trim());
      if (!attachment) return;
    }
    if (attachment) {
      parts.attachments.add(new RenderedViewDto.Attachment(name == null ? "(unnamed)" : name, type.split(";")[0].trim(),
          (long) partContent(part).length, null));
      return;
    }
    if (part.isMimeType("text/html") && parts.html == null) parts.html = textOf(part);
    else if (part.isMimeType("text/plain") && parts.plain == null) parts.plain = textOf(part);
  }

  private static String textOf(Part part) throws Exception {
    Object content = part.getContent();
    return content instanceof String s ? s : new String(partContent(part), StandardCharsets.UTF_8);
  }

  private static byte[] partContent(Part part) throws Exception {
    try (InputStream in = part.getInputStream()) {
      return in.readNBytes(MAX_RESOURCE_BYTES);
    }
  }

  private static String decode(String v) {
    try {
      return MimeUtility.decodeText(MimeUtility.unfold(v));
    } catch (Exception e) {
      return v;
    }
  }

  // ---- bytes

  private byte[] read(String path, int max) {
    try (InputStream in = storage.downloadFile(path)) {
      return in.readNBytes(max);
    } catch (IOException e) {
      throw new IllegalStateException("Couldn't read the stored file", e);
    }
  }

  /** The page's text: UTF-8 unless it doesn't decode, then Latin-1, which always does. */
  private static String text(byte[] bytes) {
    var decoder = StandardCharsets.UTF_8.newDecoder();
    try {
      return decoder.decode(java.nio.ByteBuffer.wrap(bytes)).toString();
    } catch (java.nio.charset.CharacterCodingException e) {
      return new String(bytes, Charset.forName("ISO-8859-1"));
    }
  }
}
