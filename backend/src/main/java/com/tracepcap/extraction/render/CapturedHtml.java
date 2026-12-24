package com.tracepcap.extraction.render;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Attribute;
import org.jsoup.nodes.DataNode;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;

/**
 * Captured HTML made safe to show (#1490). Captured content is hostile by assumption, so the page
 * that comes out can't run anything and can't reach anything:
 *
 * <ul>
 *   <li>Scripts, frames, plugins, {@code <base>}, refreshes and every {@code on…} handler removed;
 *       links keep their text and lose their targets (a sandbox doesn't stop a click navigating
 *       the frame); forms lose their action.
 *   <li>Images, stylesheets and fonts the capture also carried are inlined as {@code data:} URIs;
 *       anything else that would be fetched is dropped and listed as missing.
 *   <li>A Content-Security-Policy that allows {@code data:} and inline styles, nothing else, is
 *       written into the page; the frontend shows it in a sandboxed frame besides.
 * </ul>
 *
 * Pure: the resolver finds a URL's bytes in the capture.
 */
public final class CapturedHtml {

  /** A capture's copy of a URL: its bytes and type. */
  public record Resource(byte[] bytes, String mimeType) {}

  /** The safe page, how many resources it inlined, and the URLs it couldn't. */
  public record Result(String html, int inlined, Set<String> missing) {}

  static final String POLICY = "default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:;"
      + " media-src data:; form-action 'none'; base-uri 'none'";

  /** Beyond this a page stops inlining: the answer has to fit in one response. */
  static final int MAX_INLINED_BYTES = 12 * 1024 * 1024;

  private static final Pattern CSS_URL = Pattern.compile("url\\(\\s*(['\"]?)(.*?)\\1\\s*\\)", Pattern.CASE_INSENSITIVE);
  private static final Pattern CSS_IMPORT = Pattern.compile("@import[^;]*;?", Pattern.CASE_INSENSITIVE);
  private static final Set<String> REMOVED = Set.of("script", "iframe", "frame", "frameset", "object", "embed",
      "applet", "base", "portal", "template", "noembed");
  private static final Set<String> URL_ATTRIBUTES = Set.of("src", "srcset", "poster", "background", "data",
      "codebase", "cite", "longdesc", "lowsrc", "dynsrc", "manifest", "ping", "formaction", "action", "xlink:href",
      "href");

  private final Function<String, Optional<Resource>> resolver;
  private final Set<String> missing = new LinkedHashSet<>();
  private int inlined;
  private long inlinedBytes;

  private CapturedHtml(Function<String, Optional<Resource>> resolver) {
    this.resolver = resolver;
  }

  public static Result render(String html, String pageUrl, Function<String, Optional<Resource>> resolver) {
    return new CapturedHtml(resolver).run(html, pageUrl);
  }

  private Result run(String html, String pageUrl) {
    Document doc = Jsoup.parse(html == null ? "" : html, pageUrl == null ? "" : pageUrl);
    doc.select(String.join(",", REMOVED)).remove();
    doc.select("meta[http-equiv]").remove();
    doc.select("noscript").unwrap(); // scripts never run here, so show what a scriptless browser would

    // The page's own styles, then the stylesheets the capture carried, inlined; the rest go.
    for (Element style : doc.select("style")) {
      String text = style.data();
      style.empty().appendChild(new DataNode(css(text, pageUrl)));
    }
    for (Element link : doc.select("link")) {
      String rel = link.attr("rel").toLowerCase(Locale.ROOT);
      if (rel.contains("stylesheet")) {
        String url = absolute(pageUrl, link.attr("href"));
        Optional<Resource> sheet = url == null ? Optional.empty() : fetch(url);
        if (sheet.isPresent()) {
          String text = css(new String(sheet.get().bytes(), StandardCharsets.UTF_8), url);
          link.after(new Element("style").appendChild(new DataNode(text)));
        } else if (url != null) {
          missing.add(url);
        }
      }
      link.remove();
    }

    for (Element el : doc.getAllElements()) {
      for (Attribute a : el.attributes().asList()) {
        String name = a.getKey().toLowerCase(Locale.ROOT);
        if (name.startsWith("on") || name.equals("srcdoc") || name.equals("http-equiv")) {
          el.removeAttr(a.getKey());
        } else if (name.equals("style")) {
          el.attr(a.getKey(), css(a.getValue(), pageUrl));
        } else if (URL_ATTRIBUTES.contains(name)) {
          url(el, a.getKey(), name, a.getValue(), pageUrl);
        }
      }
    }
    doc.select("form").removeAttr("action");

    Element head = doc.head();
    head.prependElement("meta").attr("http-equiv", "Content-Security-Policy").attr("content", POLICY);
    head.prependElement("meta").attr("charset", "utf-8");
    doc.outputSettings().prettyPrint(false);
    return new Result(doc.outerHtml(), inlined, missing);
  }

  /** A URL attribute: inlined when it's an image or media the capture carried, else dropped. */
  private void url(Element el, String key, String name, String value, String pageUrl) {
    String tag = el.tagName().toLowerCase(Locale.ROOT);
    boolean fetched = (name.equals("src") && Set.of("img", "input", "video", "audio", "source", "track").contains(tag))
        || name.equals("poster") || name.equals("background")
        || (name.equals("href") || name.equals("xlink:href")) && tag.equals("image");
    if (name.equals("href") && tag.equals("a") || name.equals("href") && tag.equals("area")) {
      el.removeAttr(key); // the text stays; nowhere to go
      return;
    }
    if (!fetched || value.isBlank()) {
      boolean fragment = (name.equals("href") || name.equals("xlink:href")) && value.startsWith("#");
      if (!fragment) el.removeAttr(key);
      return;
    }
    if (value.startsWith("data:")) return;
    String url = absolute(pageUrl, value);
    Optional<String> data = url == null ? Optional.empty() : dataUri(url);
    if (data.isPresent()) {
      el.attr(key, data.get());
    } else {
      if (url != null) missing.add(url);
      el.removeAttr(key);
    }
  }

  /** CSS with its url()s inlined from the capture or emptied, and no @import. */
  private String css(String css, String baseUrl) {
    if (css == null || css.isEmpty()) return "";
    String noImports = CSS_IMPORT.matcher(css).replaceAll("");
    Matcher m = CSS_URL.matcher(noImports);
    StringBuilder out = new StringBuilder();
    while (m.find()) {
      String ref = m.group(2).trim();
      String replacement;
      if (ref.startsWith("data:")) {
        replacement = "url(\"" + ref.replace("\"", "%22") + "\")";
      } else {
        String url = absolute(baseUrl, ref);
        Optional<String> data = url == null ? Optional.empty() : dataUri(url);
        if (data.isPresent()) {
          replacement = "url(\"" + data.get() + "\")";
        } else {
          if (url != null) missing.add(url);
          replacement = "none";
        }
      }
      m.appendReplacement(out, Matcher.quoteReplacement(replacement));
    }
    m.appendTail(out);
    // Anything still naming a scheme a browser would fetch (expression(), behaviours) goes too.
    // and no "<": a stylesheet is written out raw, so "</style><script>" would end the element.
    return out.toString().replaceAll("(?i)expression\\s*\\(", "(").replaceAll("(?i)-moz-binding", "x-binding")
        .replace("<", "\\3c ");
  }

  private Optional<String> dataUri(String url) {
    return fetch(url).map(r -> "data:" + (r.mimeType() == null || r.mimeType().isBlank()
        ? "application/octet-stream" : r.mimeType().split(";")[0].trim()) + ";base64,"
        + Base64.getEncoder().encodeToString(r.bytes()));
  }

  private Optional<Resource> fetch(String url) {
    Optional<Resource> r = resolver.apply(url);
    if (r.isEmpty()) return r;
    if (inlinedBytes + r.get().bytes().length > MAX_INLINED_BYTES) return Optional.empty();
    inlinedBytes += r.get().bytes().length;
    inlined++;
    return r;
  }

  /** The URL a reference names, against its page; null for schemes no capture holds. */
  static String absolute(String base, String ref) {
    if (ref == null || ref.isBlank()) return null;
    try {
      URI resolved = base == null || base.isBlank() ? new URI(ref.trim()) : new URI(base).resolve(ref.trim());
      String scheme = resolved.getScheme() == null ? "" : resolved.getScheme().toLowerCase(Locale.ROOT);
      if (!scheme.equals("http") && !scheme.equals("https")) return null;
      return new URI(resolved.getScheme(), resolved.getAuthority(), resolved.getPath(), resolved.getQuery(), null)
          .toString();
    } catch (Exception e) {
      return null;
    }
  }
}
