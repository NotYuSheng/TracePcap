package com.tracepcap.extraction.render;

import io.swagger.v3.oas.annotations.media.Schema;
import java.util.List;
import java.util.UUID;

/** A captured page or email, made safe to show as it was shown (#1490). */
public record RenderedViewDto(
    UUID extractionId,
    @Schema(description = "page or email") String kind,
    @Schema(description = "The page's URL, or the email's subject") String title,
    String sourceUrl,
    @Schema(description = "Sanitised HTML: no scripts, no links out, every resource inline; show it sandboxed")
        String html,
    @Schema(description = "Images, stylesheets and fonts found in the same capture and inlined") int inlined,
    @Schema(description = "Resources the page asked for that the capture didn't carry, or a mail's remote images")
        List<String> missing,
    @Schema(description = "An email's headers: From, To, Cc, Date, Subject") List<Header> headers,
    @Schema(description = "An email's attachments, each with its extracted file when there is one")
        List<Attachment> attachments) {

  public record Header(String name, String value) {}

  public record Attachment(String name, String mimeType, Long size, UUID extractionId) {}
}
