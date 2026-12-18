package com.tracepcap.hunt;

import com.tracepcap.common.exception.FieldValidationException;
import com.tracepcap.common.net.Cidr;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/**
 * A hunt to parameterised SQL (#1491). Every identifier and expression comes from
 * {@link HuntCatalog}; every value a person typed is a bound parameter; anything the catalogue
 * doesn't name is refused with a 400. Pure.
 */
public final class HuntCompiler {

  public static final int DEFAULT_LIMIT = 100;
  public static final int MAX_LIMIT = 1_000;
  static final int MAX_GROUP_BY = 3;
  static final int MAX_MEASURES = 4;
  static final int MAX_FILTERS = 20;

  /** A result column: a field the rows are grouped by, or a measure. */
  public record Column(String key, String label, String role, String kind) {}

  public record Compiled(String sql, List<Object> params, List<Column> columns, int limit) {}

  private HuntCompiler() {}

  public static Compiled compile(UUID fileId, HuntDefinition hunt) {
    Map<String, String> errors = new LinkedHashMap<>();
    if (hunt == null) throw new FieldValidationException("A hunt is needed", Map.of("source", "Pick a source"));
    HuntCatalog.Source source = HuntCatalog.source(hunt.source());
    if (source == null) {
      throw new FieldValidationException("Unknown source", Map.of("source", "Pick one of the sources"));
    }

    List<HuntCatalog.Field> groups = new ArrayList<>();
    Set<String> seen = new LinkedHashSet<>();
    for (String key : hunt.groupBy() == null ? List.<String>of() : hunt.groupBy()) {
      HuntCatalog.Field f = source.fields().get(key);
      if (f == null) errors.put("groupBy", "Group by fields of " + source.label() + " only");
      else if (seen.add(key)) groups.add(f);
    }
    if (groups.size() > MAX_GROUP_BY) errors.put("groupBy", "Group by at most " + MAX_GROUP_BY + " fields");

    List<HuntCatalog.Measure> measures = new ArrayList<>();
    for (String key : hunt.measures() == null ? List.<String>of() : hunt.measures()) {
      HuntCatalog.Measure m = source.measures().get(key);
      if (m == null) errors.put("measures", "Measure what " + source.label() + " can count only");
      else if (measures.stream().noneMatch(x -> x.key().equals(key))) measures.add(m);
    }
    if (measures.isEmpty() && !errors.containsKey("measures")) errors.put("measures", "Pick something to count");
    if (measures.size() > MAX_MEASURES) errors.put("measures", "At most " + MAX_MEASURES + " measures");

    List<Object> params = new ArrayList<>();
    params.add(fileId);
    StringBuilder where = new StringBuilder();
    List<HuntDefinition.Filter> filters = hunt.filters() == null ? List.of() : hunt.filters();
    if (filters.size() > MAX_FILTERS) errors.put("filters", "At most " + MAX_FILTERS + " filters");
    for (int i = 0; i < filters.size() && i < MAX_FILTERS; i++) {
      String problem = filter(source, filters.get(i), where, params);
      if (problem != null) errors.put("filters[" + i + "]", problem);
    }

    int limit = hunt.limit() == null ? DEFAULT_LIMIT : hunt.limit();
    if (limit < 1 || limit > MAX_LIMIT) errors.put("limit", "Between 1 and " + MAX_LIMIT + " rows");

    // Sort by a chosen column: its position in the select list.
    List<Column> columns = new ArrayList<>();
    StringBuilder select = new StringBuilder();
    for (int i = 0; i < groups.size(); i++) {
      HuntCatalog.Field f = groups.get(i);
      select.append(i == 0 ? "" : ", ").append(f.sql()).append(" AS g").append(i);
      columns.add(new Column(f.key(), f.label(), "group", f.kind().name()));
    }
    for (int i = 0; i < measures.size(); i++) {
      HuntCatalog.Measure m = measures.get(i);
      select.append(select.length() == 0 ? "" : ", ").append(m.sql()).append(" AS m").append(i);
      columns.add(new Column(m.key(), m.label(), "measure", "NUMBER"));
    }
    int sortIndex = -1;
    String sortBy = hunt.sortBy() == null || hunt.sortBy().isBlank() ? null : hunt.sortBy();
    for (int i = 0; i < columns.size() && sortBy != null; i++) {
      if (columns.get(i).key().equals(sortBy)) sortIndex = i;
    }
    if (sortBy != null && sortIndex < 0) errors.put("sortBy", "Sort by a column the hunt shows");
    String dir = hunt.sortDir() == null ? "desc" : hunt.sortDir().toLowerCase(Locale.ROOT);
    if (!dir.equals("asc") && !dir.equals("desc")) errors.put("sortDir", "asc or desc");

    if (!errors.isEmpty()) throw new FieldValidationException("The hunt can't run as built", errors);

    if (sortIndex < 0) sortIndex = groups.size(); // the first measure
    StringBuilder sql = new StringBuilder("SELECT ").append(select).append(" FROM ").append(source.from())
        .append(where);
    if (!groups.isEmpty()) {
      sql.append(" GROUP BY ");
      for (int i = 0; i < groups.size(); i++) sql.append(i == 0 ? "" : ", ").append(i + 1);
    }
    sql.append(" ORDER BY ").append(sortIndex + 1).append(dir.equals("asc") ? " ASC" : " DESC").append(" NULLS LAST");
    for (int i = 0; i < groups.size(); i++) {
      if (i != sortIndex) sql.append(", ").append(i + 1);
    }
    // One more than asked, to know whether there were more.
    sql.append(" LIMIT ?");
    params.add(limit + 1);
    return new Compiled(sql.toString(), params, columns, limit);
  }

  /** Appends one condition; returns what's wrong with it, or null. */
  private static String filter(HuntCatalog.Source source, HuntDefinition.Filter f, StringBuilder where,
      List<Object> params) {
    if (f == null) return "Empty filter";
    HuntCatalog.Field field = source.fields().get(f.field());
    if (field == null) return "Filter on fields of " + source.label() + " only";
    String op = f.op() == null ? "" : f.op();
    String col = field.sql();
    String value = f.value() == null ? "" : f.value().trim();
    switch (op) {
      case "empty" -> {
        where.append(" AND ").append(col).append(" IS NULL");
        return null;
      }
      case "notEmpty" -> {
        where.append(" AND ").append(col).append(" IS NOT NULL");
        return null;
      }
      default -> {
        // every other operator takes a value
      }
    }
    if (value.isEmpty()) return "Give a value";
    switch (field.kind()) {
      case NUMBER -> {
        long n;
        try {
          n = Long.parseLong(value);
        } catch (NumberFormatException e) {
          return "A whole number";
        }
        String cmp = switch (op) {
          case "eq" -> " = ?";
          case "ne" -> " IS DISTINCT FROM ?";
          case "gt" -> " > ?";
          case "gte" -> " >= ?";
          case "lt" -> " < ?";
          case "lte" -> " <= ?";
          default -> null;
        };
        if (cmp == null) return "Compare a number with =, ≠, <, ≤, > or ≥";
        where.append(" AND ").append(col).append(cmp);
        params.add(n);
        return null;
      }
      case BOOLEAN -> {
        if (!value.equalsIgnoreCase("true") && !value.equalsIgnoreCase("false")) return "true or false";
        if (!op.equals("eq") && !op.equals("ne")) return "Compare a yes/no with = or ≠";
        where.append(" AND ").append(col).append(op.equals("eq") ? " = ?" : " IS DISTINCT FROM ?");
        params.add(Boolean.parseBoolean(value.toLowerCase(Locale.ROOT)));
        return null;
      }
      case ADDRESS -> {
        if (op.equals("inCidr") || op.equals("notInCidr")) {
          String cidr;
          try {
            cidr = Cidr.normalise(value);
          } catch (IllegalArgumentException e) {
            return "A network, like 10.0.0.0/8 or fd00::/8";
          }
          where.append(" AND ").append(op.equals("inCidr")
              ? "ip_inet(" + col + ") <<= CAST(? AS inet)"
              : "NOT COALESCE(ip_inet(" + col + ") <<= CAST(? AS inet), false)");
          params.add(cidr);
          return null;
        }
        return text(op, col, value, where, params, true);
      }
      default -> {
        return text(op, col, value, where, params, false);
      }
    }
  }

  private static String text(String op, String col, String value, StringBuilder where, List<Object> params,
      boolean address) {
    switch (op) {
      case "eq" -> {
        where.append(" AND ").append(col).append(" = ?");
        params.add(value);
      }
      case "ne" -> {
        where.append(" AND ").append(col).append(" IS DISTINCT FROM ?");
        params.add(value);
      }
      case "contains", "notContains" -> {
        String like = "%" + value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%";
        where.append(" AND ").append(op.equals("contains")
            ? col + " ILIKE ? ESCAPE '\\'"
            : "COALESCE(" + col + " NOT ILIKE ? ESCAPE '\\', true)");
        params.add(like);
      }
      default -> {
        return address ? "Compare an address with =, ≠, contains, or in a network" : "Compare text with =, ≠ or contains";
      }
    }
    return null;
  }
}
