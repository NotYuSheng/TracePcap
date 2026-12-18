package com.tracepcap.extraction.render;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.tracepcap.extraction.entity.ExtractedFileEntity;
import com.tracepcap.extraction.repository.ExtractedFileRepository;
import com.tracepcap.file.entity.FileEntity;
import com.tracepcap.file.service.StorageService;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** A captured email and page, as they were shown (#1490). */
class RenderedViewServiceTest {

  private final ExtractedFileRepository repo = mock(ExtractedFileRepository.class);
  private final StorageService storage = mock(StorageService.class);
  private final RenderedViewService service = new RenderedViewService(repo, storage);
  private final UUID fileId = UUID.randomUUID();
  private final FileEntity file = FileEntity.builder().id(fileId).build();

  private ExtractedFileEntity stored(String name, String mime, String method, String url, String path, byte[] data,
      UUID parent) {
    ExtractedFileEntity e = ExtractedFileEntity.builder().id(UUID.randomUUID()).file(file).filename(name)
        .mimeType(mime).extractionMethod(method).sourceUrl(url).minioPath(path).fileSize((long) data.length)
        .parentId(parent).build();
    when(storage.downloadFile(path)).thenAnswer(i -> new ByteArrayInputStream(data));
    when(repo.findById(e.getId())).thenReturn(Optional.of(e));
    return e;
  }

  @Test
  void anEmailShowsItsHeadersBody_inlineImage_andAttachments_withoutItsTracker() {
    String png = Base64.getEncoder().encodeToString(new byte[] {(byte) 0x89, 'P', 'N', 'G'});
    String eml = String.join("\r\n",
        "From: Ben <ben@example.com>", "To: ops@example.com", "Subject: =?UTF-8?Q?Invoice_=E2=82=AC40?=",
        "Date: Thu, 17 Dec 2026 10:00:00 +0000", "MIME-Version: 1.0",
        "Content-Type: multipart/mixed; boundary=\"b1\"", "", "--b1",
        "Content-Type: multipart/related; boundary=\"b2\"", "", "--b2", "Content-Type: text/html; charset=utf-8", "",
        "<p>Pay now <a href=\"http://evil.example/pay\">here</a><img src=\"cid:logo@x\">"
            + "<img src=\"http://track.example/p.gif\"><script>alert(1)</script></p>",
        "--b2", "Content-Type: image/png", "Content-ID: <logo@x>", "Content-Transfer-Encoding: base64", "", png,
        "--b2--", "--b1", "Content-Type: application/pdf; name=\"invoice.pdf\"",
        "Content-Disposition: attachment; filename=\"invoice.pdf\"", "Content-Transfer-Encoding: base64", "",
        Base64.getEncoder().encodeToString("%PDF-1.4".getBytes()), "--b1--", "");
    ExtractedFileEntity mail = stored("Invoice.eml", "message/rfc822", "tshark_imf", null, "m/1",
        eml.getBytes(StandardCharsets.UTF_8), null);
    ExtractedFileEntity pdf = stored("invoice.pdf", "application/pdf", "tshark_imf", null, "m/2",
        "%PDF-1.4".getBytes(), mail.getId());
    when(repo.findByFileIdOrderByCreatedAtAsc(fileId)).thenReturn(List.of(mail, pdf));

    var view = service.render(fileId, mail.getId());

    assertThat(view.kind()).isEqualTo("email");
    assertThat(view.title()).isEqualTo("Invoice €40");
    assertThat(view.headers()).extracting(h -> h.name() + ": " + h.value())
        .contains("From: Ben <ben@example.com>", "To: ops@example.com");
    assertThat(view.html()).contains("Pay now").contains("src=\"data:image/png;base64,")
        .doesNotContain("track.example").doesNotContain("evil.example").doesNotContain("<script");
    assertThat(view.attachments()).singleElement().satisfies(a -> {
      assertThat(a.name()).isEqualTo("invoice.pdf");
      assertThat(a.extractionId()).isEqualTo(pdf.getId());
    });
  }

  @Test
  void aPageGetsItsImagesFromTheSameCapture() {
    ExtractedFileEntity page = stored("index.html", "text/html", "tshark_http", "http://nas.example/admin/", "p/1",
        "<html><body><img src=\"logo.png\"><img src=\"/missing.png\"></body></html>".getBytes(), null);
    ExtractedFileEntity logo = stored("logo.png", "image/png", "tshark_http", "http://nas.example/admin/logo.png",
        "p/2", new byte[] {1, 2, 3}, null);
    when(repo.findByFileIdOrderByCreatedAtAsc(fileId)).thenReturn(List.of(page, logo));

    var view = service.render(fileId, page.getId());

    assertThat(view.kind()).isEqualTo("page");
    assertThat(view.html()).contains("data:image/png;base64,AQID");
    assertThat(view.inlined()).isEqualTo(1);
    assertThat(view.missing()).containsExactly("http://nas.example/missing.png");
  }

  @Test
  void otherFilesAndOtherCapturesAreRefused() {
    ExtractedFileEntity zip = stored("a.zip", "application/zip", "tshark_http", null, "z/1", new byte[] {1}, null);
    assertThatThrownBy(() -> service.render(fileId, zip.getId())).isInstanceOf(IllegalArgumentException.class);
    assertThatThrownBy(() -> service.render(UUID.randomUUID(), zip.getId()))
        .isInstanceOf(com.tracepcap.common.exception.ResourceNotFoundException.class);
  }
}
