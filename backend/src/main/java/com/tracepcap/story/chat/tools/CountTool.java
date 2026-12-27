package com.tracepcap.story.chat.tools;

import com.fasterxml.jackson.databind.JsonNode;
import com.tracepcap.common.exception.FieldValidationException;
import com.tracepcap.hunt.HuntCatalog;
import com.tracepcap.hunt.HuntCompiler;
import com.tracepcap.hunt.HuntDefinition;
import com.tracepcap.hunt.HuntResultDto;
import com.tracepcap.hunt.HuntService;
import com.tracepcap.story.chat.ChatTool;
import com.tracepcap.story.service.LlmToolSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;

/**
 * Exact totals over the whole capture (#1491's hunt engine): group a source's records and count or
 * add them up. The other tools return samples (a few dozen rows), so "who sent the most bytes" from
 * them is the model's arithmetic over part of the data; this counts every row in the database.
 *
 * <p>Arguments are flat strings, which local models fill in more reliably than nested arrays:
 * comma-separated keys for groupBy and measures, and conditions as {@code field op value} joined by
 * {@code ;}. The catalogue decides what's valid; nothing the model writes becomes SQL.
 */
@Component
@RequiredArgsConstructor
class CountTool implements ChatTool {

  static final int DEFAULT_ROWS = 20;
  static final int MAX_ROWS = 100;

  private final HuntService hunts;

  public String name() { return "count"; }
  public String label() { return "Count and group"; }
  public String summary() { return "exact totals over every record, grouped"; }
  public String example() { return "Which hosts sent the most bytes to port 443?"; }

  public LlmToolSpec spec() {
    return new LlmToolSpec(name(),
        "Exact totals over EVERY record in the capture, grouped and sorted: top talkers, the most"
            + " looked-up names, how many hosts triggered each alert. Use it whenever the answer is a"
            + " count, a sum, a 'most' or a 'how many'; the other tools return samples, so don't add"
            + " those up. Pick a source, what to group by (none gives one row of totals), what to"
            + " count, and optional conditions.\n" + catalogue(),
        LlmToolSpec.schema()
            .enumProperty("source", "Which records to count.",
                HuntCatalog.sources().stream().map(HuntCatalog.Source::key).toList())
            .property("groupBy", "string",
                "Up to three field keys of the source, comma-separated, e.g. 'srcIp' or 'srcIp,dstPort'."
                    + " Empty: one row of totals.")
            .property("measures", "string",
                "One to four measure keys of the source, comma-separated, e.g. 'bytes,count'."
                    + " Empty: the source's first measure.")
            .property("where", "string",
                "Conditions, all of which must hold, separated by ';'. Each is 'field op value', e.g."
                    + " 'dstPort eq 443; srcIp inCidr 10.0.0.0/8; hostname contains google'. Ops: eq, ne,"
                    + " contains, notContains, gt, gte, lt, lte, inCidr, notInCidr, empty, notEmpty (the"
                    + " last two take no value).")
            .property("sortBy", "string", "A group-by field or measure key. Empty: the first measure.")
            .enumProperty("sortDir", "desc (largest first, the default) or asc.", List.of("desc", "asc"))
            .property("limit", "integer",
                "How many rows (default " + DEFAULT_ROWS + ", at most " + MAX_ROWS + ").")
            .require("source")
            .build());
  }

  /** Every source with its keys, so the model can name them without guessing. */
  static String catalogue() {
    return HuntCatalog.sources().stream().map(s -> "- " + s.key() + " (" + s.description() + "). Fields: "
        + String.join(", ", s.fields().keySet()) + ". Measures: "
        + s.measures().values().stream().map(m -> m.key() + " (" + m.label() + ")").collect(Collectors.joining(", "))
        + ".").collect(Collectors.joining("\n"));
  }

  public Result run(ChatToolContext ctx, JsonNode args) {
    String sourceKey = ToolArgs.text(args, "source");
    HuntCatalog.Source source = sourceKey == null ? null : HuntCatalog.source(sourceKey);
    if (source == null) {
      throw new IllegalArgumentException("source must be one of "
          + HuntCatalog.sources().stream().map(HuntCatalog.Source::key).toList());
    }
    List<String> measures = keys(ToolArgs.text(args, "measures"));
    if (measures.isEmpty()) measures = List.of(source.measures().keySet().iterator().next());
    String dir = ToolArgs.text(args, "sortDir");
    HuntDefinition hunt = new HuntDefinition(source.key(), conditions(ToolArgs.text(args, "where")),
        keys(ToolArgs.text(args, "groupBy")), measures, ToolArgs.text(args, "sortBy"),
        "asc".equalsIgnoreCase(dir) ? "asc" : "desc", ToolArgs.limit(args, DEFAULT_ROWS, MAX_ROWS));

    HuntResultDto result;
    try {
      result = hunts.run(ctx.fileId(), hunt);
    } catch (FieldValidationException e) {
      // Back to the model, field by field, so it can fix the call.
      throw new IllegalArgumentException(e.getMessage() + ": " + e.getErrors().entrySet().stream()
          .map(x -> x.getKey() + ": " + x.getValue()).collect(Collectors.joining("; ")));
    }

    List<String> keys = result.columns().stream().map(HuntCompiler.Column::key).toList();
    List<Map<String, Object>> rows = new ArrayList<>();
    for (List<Object> row : result.rows()) {
      Map<String, Object> r = new LinkedHashMap<>();
      for (int i = 0; i < keys.size(); i++) r.put(keys.get(i), row.get(i));
      rows.add(r);
    }
    Map<String, Object> data = new LinkedHashMap<>();
    data.put("columns", result.columns().stream().map(c -> c.key() + " = " + c.label()).toList());
    data.put("rows", rows);
    data.put("moreRowsMatched", result.truncated());

    String grouped = hunt.groupBy().isEmpty() ? "totals"
        : "by " + hunt.groupBy().stream().map(k -> source.fields().get(k).label().toLowerCase())
            .collect(Collectors.joining(", then "));
    String count = rows.size() + (result.truncated() ? "+" : "") + (rows.size() == 1 ? " row" : " rows");
    return Result.of(source.label() + " " + grouped + " · " + count, data);
  }

  private static List<String> keys(String csv) {
    if (csv == null) return List.of();
    return Arrays.stream(csv.split(",")).map(String::trim).filter(k -> !k.isEmpty()).toList();
  }

  /** {@code dstPort eq 443; srcIp inCidr 10.0.0.0/8}: the value is the rest, so it may hold spaces. */
  static List<HuntDefinition.Filter> conditions(String where) {
    if (where == null) return List.of();
    List<HuntDefinition.Filter> out = new ArrayList<>();
    for (String part : where.split(";")) {
      String c = part.trim();
      if (c.isEmpty()) continue;
      String[] t = c.split("\\s+", 3);
      if (t.length < 2) {
        throw new IllegalArgumentException("Each condition is 'field op value', got '" + c + "'");
      }
      String value = t.length == 3 ? stripQuotes(t[2].trim()) : null;
      out.add(new HuntDefinition.Filter(t[0], t[1], value));
    }
    return out;
  }

  private static String stripQuotes(String v) {
    if (v.length() >= 2 && (v.startsWith("'") && v.endsWith("'") || v.startsWith("\"") && v.endsWith("\""))) {
      return v.substring(1, v.length() - 1);
    }
    return v;
  }
}
