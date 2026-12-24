package com.tracepcap.extraction.render;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/** Captured HTML can't run anything or reach anything once rendered (#1490). */
class CapturedHtmlTest {

  private static final byte[] PNG = {(byte) 0x89, 'P', 'N', 'G'};

  private static final Map<String, CapturedHtml.Resource> CAPTURE = Map.of(
      "http://intranet.example/logo.png", new CapturedHtml.Resource(PNG, "image/png"),
      "http://intranet.example/css/site.css", new CapturedHtml.Resource(
          "body{background:url(../img/bg.png)} @import url(http://evil.example/x.css);".getBytes(StandardCharsets.UTF_8),
          "text/css"),
      "http://intranet.example/img/bg.png", new CapturedHtml.Resource(PNG, "image/png"));

  private static CapturedHtml.Result render(String html) {
    return CapturedHtml.render(html, "http://intranet.example/admin/index.html",
        url -> Optional.ofNullable(CAPTURE.get(url)));
  }

  @Test
  void nothingRuns() {
    String out = render("""
        <html><head><script>alert(1)</script><base href="http://evil.example/">
        <meta http-equiv="refresh" content="0;url=http://evil.example/"></head>
        <body onload="alert(2)"><img src="/logo.png" onerror="alert(3)">
        <iframe src="http://evil.example/"></iframe><object data="x.swf"></object><embed src="x">
        <svg><script>alert(4)</script><a xlink:href="javascript:alert(5)">x</a></svg>
        <div srcdoc="<script>alert(6)</script>">d</div></body></html>""").html();
    assertThat(out).doesNotContainIgnoringCase("<script").doesNotContain("alert(").doesNotContainIgnoringCase("onload")
        .doesNotContainIgnoringCase("onerror").doesNotContainIgnoringCase("<iframe").doesNotContainIgnoringCase("<object")
        .doesNotContainIgnoringCase("<embed").doesNotContainIgnoringCase("<base").doesNotContain("refresh")
        .doesNotContain("javascript:").doesNotContain("srcdoc");
  }

  @Test
  void nothingIsFetched_whatTheCaptureHadIsInlined_theRestListedMissing() {
    var r = render("""
        <html><head><link rel="stylesheet" href="../css/site.css"><link rel="icon" href="/favicon.ico"></head>
        <body><img src="/logo.png"><img src="http://cdn.example/a.png" srcset="/logo.png 2x">
        <div style="background-image:url('http://cdn.example/b.png')">x</div>
        <a href="http://evil.example/phish">Sign in</a><form action="http://evil.example/steal"><input></form>
        </body></html>""");
    String out = r.html();
    assertThat(out).contains("Content-Security-Policy").contains("default-src 'none'");
    assertThat(out).contains("src=\"data:image/png;base64,").contains("url(\"data:image/png;base64,");
    assertThat(out).doesNotContain("http://").doesNotContain("@import").doesNotContain("srcset");
    assertThat(out).contains(">Sign in</a>");
    assertThat(r.inlined()).isEqualTo(3); // the logo, the stylesheet, its background
    assertThat(r.missing()).containsExactlyInAnyOrder("http://cdn.example/a.png", "http://cdn.example/b.png");
  }

  @Test
  void onlyWebUrlsResolve() {
    assertThat(CapturedHtml.absolute("http://h/a/b.html", "../c.png")).isEqualTo("http://h/c.png");
    assertThat(CapturedHtml.absolute("http://h/a/", "c.png?x=1#frag")).isEqualTo("http://h/a/c.png?x=1");
    assertThat(CapturedHtml.absolute("http://h/", "javascript:alert(1)")).isNull();
    assertThat(CapturedHtml.absolute("http://h/", "file:///etc/passwd")).isNull();
  }

  @Test
  void aCapturedStylesheetCantBreakOutOfItsElement() {
    byte[] hostile = "p{}</style><script>alert(1)</script><style>".getBytes(StandardCharsets.UTF_8);
    String out = CapturedHtml.render("<html><head><link rel=stylesheet href=/s.css></head><body>x</body></html>",
        "http://h/", url -> Optional.of(new CapturedHtml.Resource(hostile, "text/css"))).html();
    assertThat(out).doesNotContainIgnoringCase("<script").containsOnlyOnce("</style>");
    assertThat(out).contains("\\3c /style>");
  }
}
