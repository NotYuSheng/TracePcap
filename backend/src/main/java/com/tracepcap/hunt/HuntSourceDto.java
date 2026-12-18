package com.tracepcap.hunt;

import java.util.List;

/** A source a hunt can start from, with what it can filter, group by and count (#1491). */
public record HuntSourceDto(String key, String label, String description, List<FieldDto> fields,
    List<MeasureDto> measures) {

  public record FieldDto(String key, String label, String kind) {}

  public record MeasureDto(String key, String label) {}
}
