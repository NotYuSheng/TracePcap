package com.tracepcap.story.chat.tools;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracepcap.common.exception.FieldValidationException;
import com.tracepcap.hunt.HuntCompiler.Column;
import com.tracepcap.hunt.HuntDefinition;
import com.tracepcap.hunt.HuntDefinition.Filter;
import com.tracepcap.hunt.HuntResultDto;
import com.tracepcap.hunt.HuntService;
import com.tracepcap.story.chat.ChatTool.ChatToolContext;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

/** The chat's exact-count tool: flat arguments in, the hunt engine's totals out (#1491). */
class CountToolTest {

  private static final UUID FILE = UUID.randomUUID();
  private static final ChatToolContext CTX = new ChatToolContext(FILE, null);
  private static final ObjectMapper JSON = new ObjectMapper();

  private final HuntService hunts = mock(HuntService.class);
  private final CountTool tool = new CountTool(hunts);

  @Test
  void topTalkersTo443_becomeAHunt_andRowsComeBackKeyed() throws Exception {
    when(hunts.run(eq(FILE), any())).thenReturn(new HuntResultDto(
        List.of(new Column("srcIp", "Source address", "group", "ADDRESS"),
            new Column("bytes", "Bytes", "measure", "NUMBER")),
        List.of(List.of("10.0.0.5", 2048L), List.of("10.0.0.7", 512L)), true));

    var result = tool.run(CTX, JSON.readTree("""
        {"source":"conversations","groupBy":"srcIp","measures":"bytes, count",
         "where":"dstPort eq 443; hostname contains 'google mail'; tlsVersion notEmpty","limit":2}"""));

    ArgumentCaptor<HuntDefinition> sent = ArgumentCaptor.forClass(HuntDefinition.class);
    verify(hunts).run(eq(FILE), sent.capture());
    HuntDefinition h = sent.getValue();
    assertThat(h.groupBy()).containsExactly("srcIp");
    assertThat(h.measures()).containsExactly("bytes", "count");
    assertThat(h.filters()).containsExactly(new Filter("dstPort", "eq", "443"),
        new Filter("hostname", "contains", "google mail"), new Filter("tlsVersion", "notEmpty", null));
    assertThat(h.sortDir()).isEqualTo("desc");
    assertThat(h.limit()).isEqualTo(2);

    assertThat(result.summary()).isEqualTo("Conversations by source address · 2+ rows");
    @SuppressWarnings("unchecked")
    var data = (Map<String, Object>) result.data();
    assertThat(data.get("rows")).isEqualTo(List.of(Map.of("srcIp", "10.0.0.5", "bytes", 2048L),
        Map.of("srcIp", "10.0.0.7", "bytes", 512L)));
    assertThat(data).containsEntry("moreRowsMatched", true);
  }

  @Test
  void noMeasureMeansTheSourcesFirst_andNoGroupIsOneRowOfTotals() throws Exception {
    when(hunts.run(eq(FILE), any())).thenReturn(new HuntResultDto(
        List.of(new Column("queries", "Queries", "measure", "NUMBER")), List.of(List.of(42L)), false));

    var result = tool.run(CTX, JSON.readTree("{\"source\":\"dns\"}"));

    ArgumentCaptor<HuntDefinition> sent = ArgumentCaptor.forClass(HuntDefinition.class);
    verify(hunts).run(eq(FILE), sent.capture());
    assertThat(sent.getValue().measures()).containsExactly("queries");
    assertThat(sent.getValue().groupBy()).isEmpty();
    assertThat(result.summary()).isEqualTo("DNS lookups totals · 1 row");
  }

  @Test
  void whatTheModelGotWrong_goesBackToItAsAnArgumentError() throws Exception {
    assertThatThrownBy(() -> tool.run(CTX, JSON.readTree("{\"source\":\"packets\"}")))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("conversations");
    assertThatThrownBy(() -> tool.run(CTX, JSON.readTree("{\"source\":\"dns\",\"where\":\"name\"}")))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("field op value");

    when(hunts.run(eq(FILE), any())).thenThrow(
        new FieldValidationException("The hunt can't run as built", Map.of("groupBy", "Unknown field: srcAddr")));
    assertThatThrownBy(() -> tool.run(CTX, JSON.readTree("{\"source\":\"conversations\",\"groupBy\":\"srcAddr\"}")))
        .isInstanceOf(IllegalArgumentException.class).hasMessageContaining("groupBy: Unknown field: srcAddr");
  }

  @Test
  void theDescriptionNamesEverySourcesKeys() {
    String described = tool.spec().description();
    assertThat(described).contains("- conversations (", "srcIp", "dstPort", "- dns (", "- alerts (");
  }
}
