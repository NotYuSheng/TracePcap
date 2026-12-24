package com.tracepcap.conversation.anonymise;

import io.swagger.v3.oas.annotations.media.Schema;
import java.util.List;

/** What an anonymised export keeps (#1485). Everything else is replaced or cut. */
public record CreateAnonymisedExportRequest(
    @Schema(description = "Keep the vendor half of each MAC") boolean keepVendorPrefix,
    @Schema(description = "Keep these protocols' payloads (dns, http); every other payload is cut")
        List<String> keepPayload,
    @Schema(description = "A key from an earlier export (64 hex characters), to get the same mapping")
        String key,
    @Schema(description = "The conversations page's filters as its query string; empty for the whole capture")
        String filterQuery) {}
