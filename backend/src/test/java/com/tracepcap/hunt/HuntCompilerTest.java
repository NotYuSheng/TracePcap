package com.tracepcap.hunt;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.tracepcap.common.exception.FieldValidationException;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** A hunt compiles to SQL from the catalogue only; what people type is bound, never spliced (#1491). */
class HuntCompilerTest {

  private static final UUID FILE = UUID.randomUUID();

  private static HuntDefinition hunt(String source, List<HuntDefinition.Filter> filters, List<String> groupBy,
      List<String> measures, String sortBy) {
    return new HuntDefinition(source, filters, groupBy, measures, sortBy, null, null);
  }

  @Test
  void topTalkersTo443ByBytes() {
    var q = HuntCompiler.compile(FILE, hunt("conversations",
        List.of(new HuntDefinition.Filter("dstPort", "eq", "443"), new HuntDefinition.Filter("srcIp", "inCidr", "10.0.0.7")),
        List.of("srcIp"), List.of("bytes", "count"), "bytes"));
    assertThat(q.sql()).isEqualTo("SELECT c.src_ip AS g0, sum(c.total_bytes) AS m0, count(*) AS m1"
        + " FROM conversations c WHERE c.file_id = ? AND c.dst_port = ? AND ip_inet(c.src_ip) <<= CAST(? AS inet)"
        + " GROUP BY 1 ORDER BY 2 DESC NULLS LAST, 1 LIMIT ?");
    assertThat(q.params()).containsExactly(FILE, 443L, "10.0.0.7/32", 101);
    assertThat(q.columns()).extracting(HuntCompiler.Column::key).containsExactly("srcIp", "bytes", "count");
  }

  @Test
  void whatPeopleTypeIsAlwaysAParameter() {
    String evil = "x'; DROP TABLE files; --";
    var q = HuntCompiler.compile(FILE, hunt("dns",
        List.of(new HuntDefinition.Filter("name", "contains", evil), new HuntDefinition.Filter("type", "ne", evil)),
        List.of("name"), List.of("queries"), null));
    assertThat(q.sql()).doesNotContain("DROP").doesNotContain(evil);
    assertThat(q.params()).contains("%x'; DROP TABLE files; --%", evil);
  }

  @Test
  void anythingTheCatalogueDoesntNameIsRefused() {
    assertThatThrownBy(() -> HuntCompiler.compile(FILE, hunt("files", null, null, List.of("count"), null)))
        .isInstanceOf(FieldValidationException.class);
    assertThatThrownBy(() -> HuntCompiler.compile(FILE,
        hunt("conversations", null, List.of("c.src_ip; DROP TABLE files"), List.of("count"), null)))
        .isInstanceOf(FieldValidationException.class);
    assertThatThrownBy(() -> HuntCompiler.compile(FILE,
        hunt("conversations", null, null, List.of("count(*) FROM files --"), null)))
        .isInstanceOf(FieldValidationException.class);
    assertThatThrownBy(() -> HuntCompiler.compile(FILE,
        hunt("conversations", List.of(new HuntDefinition.Filter("srcIp", "OR 1=1", "x")), null, List.of("count"), null)))
        .isInstanceOf(FieldValidationException.class);
    assertThatThrownBy(() -> HuntCompiler.compile(FILE,
        hunt("conversations", null, List.of("srcIp"), List.of("count"), "1; DROP TABLE files")))
        .isInstanceOf(FieldValidationException.class);
  }

  @Test
  void valuesAreCheckedForTheirKind() {
    var e = org.junit.jupiter.api.Assertions.assertThrows(FieldValidationException.class, () -> HuntCompiler.compile(FILE,
        hunt("conversations", List.of(new HuntDefinition.Filter("dstPort", "eq", "https"),
            new HuntDefinition.Filter("srcIp", "inCidr", "not-a-network"),
            new HuntDefinition.Filter("hostname", "gt", "a")), null, List.of("count"), null)));
    assertThat(e.getErrors()).containsKeys("filters[0]", "filters[1]", "filters[2]");
  }

  @Test
  void noGroupIsOneRowOfTotals_andAnEmptyCellPivotsToIsNull() {
    var q = HuntCompiler.compile(FILE, hunt("http", List.of(new HuntDefinition.Filter("software", "empty", null)),
        null, List.of("requests"), null));
    assertThat(q.sql()).isEqualTo("SELECT sum(h.request_count) AS m0 FROM http_endpoint_log h WHERE h.file_id = ?"
        + " AND h.server_software IS NULL ORDER BY 1 DESC NULLS LAST LIMIT ?");
  }
}
