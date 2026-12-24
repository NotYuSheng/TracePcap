package com.tracepcap.conversation.service;

import io.swagger.v3.oas.annotations.media.Schema;
import java.time.Instant;
import java.util.List;

/**
 * One conversation's traffic over its own time (#430): bytes each way and packets per bucket, from
 * its packets. The conversation stays one row; this is how its traffic was spread inside it.
 */
public record ConversationActivityDto(
    Instant start,
    Instant end,
    @Schema(description = "Each bucket's width, in milliseconds") long bucketMs,
    @Schema(description = "Every bucket from start to end, empty ones included") List<Bucket> buckets,
    @Schema(description = "Packets the series is drawn from") long packetsStored,
    @Schema(description = "Packets the conversation counted; more than stored means the series is partial")
        long packetCount) {

  /** One stretch of the conversation. */
  public record Bucket(Instant at, long sent, long received, long packets) {}
}
