package com.tracepcap.hunt;

import io.swagger.v3.oas.annotations.media.Schema;
import java.util.List;

/**
 * A hunt (#1491), picked from {@link HuntCatalog}: a source, filters, what to group by, what to count,
 * and the order. Names only; the SQL is the catalogue's.
 */
public record HuntDefinition(
    @Schema(description = "A source key: conversations, userAgents, dns, http, alerts") String source,
    List<Filter> filters,
    @Schema(description = "Up to three field keys to group by; none gives one row of totals") List<String> groupBy,
    @Schema(description = "One to four measure keys") List<String> measures,
    @Schema(description = "A group-by field or measure key to sort by; the first measure when empty")
        String sortBy,
    @Schema(description = "asc or desc (the default)") String sortDir,
    @Schema(description = "At most this many rows, 1 to 1000; 100 when empty") Integer limit) {

  /**
   * One condition. {@code op}: eq, ne, contains, notContains, gt, gte, lt, lte, inCidr, notInCidr,
   * empty, notEmpty. {@code value} is unused for empty and notEmpty.
   */
  public record Filter(String field, String op, String value) {}
}
