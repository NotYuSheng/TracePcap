package com.tracepcap.conversation.anonymise;

import com.fasterxml.jackson.annotation.JsonInclude;
import io.swagger.v3.oas.annotations.media.Schema;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** An anonymised export of a capture (#1485). {@code key} is set only in the answer that created it. */
@JsonInclude(JsonInclude.Include.NON_NULL)
public record AnonymisedExportDto(
    UUID id,
    UUID fileId,
    @Schema(description = "PENDING, RUNNING, DONE or FAILED") String status,
    boolean keepVendorPrefix,
    @Schema(description = "Protocols whose payload was kept: dns, http") List<String> keepPayload,
    String createdBy,
    Instant createdAt,
    Instant finishedAt,
    Long packetCount,
    Integer addressCount,
    Integer macCount,
    Integer nameCount,
    String error,
    @Schema(description = "The filters it was cut to, as a query string; absent for the whole capture")
        String filterQuery,
    @Schema(description = "The key, hex, shown once: give it again to anonymise the same way")
        String key) {}
