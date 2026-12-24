package com.tracepcap.hunt;

import io.swagger.v3.oas.annotations.media.Schema;
import java.util.List;

/** A hunt's answer (#1491): its columns, its rows in that order, and whether there were more. */
public record HuntResultDto(
    List<HuntCompiler.Column> columns,
    @Schema(description = "Each row's values, in the columns' order") List<List<Object>> rows,
    @Schema(description = "More rows matched than the limit") boolean truncated) {}
