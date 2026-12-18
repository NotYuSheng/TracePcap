package com.tracepcap.monitor.dto;

import io.swagger.v3.oas.annotations.media.Schema;

/** A host's traffic in one snapshot, against its usual (#429). */
public record TopTalkerDto(
    String ip,
    long sent,
    long received,
    long total,
    long flows,
    @Schema(description = "Its usual sent bytes: the median of the earlier captures it's in; null with fewer than 2")
        Long usualSent,
    @Schema(description = "Its usual total bytes, likewise") Long usualTotal,
    @Schema(description = "Sent against its usual; null without one") Double sentRatio,
    @Schema(description = "Total against its usual; null without one") Double totalRatio,
    @Schema(description = "Inside the network, by its ranges") boolean local) {}
