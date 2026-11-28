package com.tracepcap.story.chat.tools;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.tracepcap.analysis.spi.IdsAlertLookup;
import com.tracepcap.analysis.spi.IdsAlertLookup.IdsAlertFacts;
import com.tracepcap.extraction.spi.ExtractedFileLookup;
import com.tracepcap.extraction.spi.ExtractedFileLookup.ExtractedFileFacts;
import com.tracepcap.story.chat.ChatTool.ChatToolContext;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** The IDS-alert and extracted-file tools the chat and the story's agent use (#624). */
class IdsAndFilesToolsTest {

  private static final UUID FILE = UUID.randomUUID();
  private static final ChatToolContext CTX = new ChatToolContext(FILE, null);
  private static final ObjectMapper JSON = new ObjectMapper();

  private static IdsAlertFacts alert(long sid, String sig, int severity, String src, String dst, int minute) {
    return new IdsAlertFacts(UUID.randomUUID(), LocalDateTime.of(2026, 1, 1, 10, minute), src, 50000, dst, 80,
        sid, 1, sig, "Trojan", severity, null, null, null, Map.of(), "GET", "evil.example", "/payload", null, 200);
  }

  @Test
  void alertsAreGroupedBySignature_mostSevereFirst_andFilterable() throws Exception {
    IdsAlertLookup lookup = mock(IdsAlertLookup.class);
    when(lookup.forFile(FILE)).thenReturn(List.of(
        alert(1, "ET POLICY curl UA", 3, "10.0.0.5", "1.2.3.4", 1),
        alert(2, "ET MALWARE STRRAT CnC", 1, "10.0.0.5", "5.6.7.8", 2),
        alert(2, "ET MALWARE STRRAT CnC", 1, "10.0.0.5", "5.6.7.8", 9),
        alert(1, "ET POLICY curl UA", 3, "10.0.0.7", "1.2.3.4", 3)));
    var tool = new IdsAlertsTool(lookup);

    var all = tool.run(CTX, JSON.readTree("{}"));
    assertThat(all.summary()).isEqualTo("4 alerts from 2 signatures, most severe ET MALWARE STRRAT CnC");
    @SuppressWarnings("unchecked")
    var rows = (List<Map<String, Object>>) ((Map<String, Object>) all.data()).get("bySignature");
    assertThat(rows.get(0)).containsEntry("signature", "ET MALWARE STRRAT CnC").containsEntry("count", 2)
        .containsEntry("first", "2026-01-01T10:02").containsEntry("last", "2026-01-01T10:09")
        .containsEntry("sampleRequest", "GET evil.example/payload");

    assertThat(tool.run(CTX, JSON.readTree("{\"ip\":\"10.0.0.7\"}")).summary()).startsWith("1 alert from 1 signature");
    assertThat(tool.run(CTX, JSON.readTree("{\"maxSeverity\":1}")).summary()).startsWith("2 alerts from 1 signature");
    assertThat(tool.run(CTX, JSON.readTree("{\"signature\":\"nothing\"}")).summary()).isEqualTo("no alerts matching");
  }

  @Test
  void filesAreListedWithoutContents_andGuessesCanBeLeftOut() throws Exception {
    ExtractedFileLookup lookup = mock(ExtractedFileLookup.class);
    when(lookup.extractedFiles(FILE)).thenReturn(List.of(
        new ExtractedFileFacts(UUID.randomUUID(), "update.exe", "application/x-dosexec", 2048L, "ab12", "http", false, "http://evil.example/update.exe"),
        new ExtractedFileFacts(UUID.randomUUID(), "carved.bin", "application/x-dosexec", 512L, "cd34", "magic_bytes", false),
        new ExtractedFileFacts(UUID.randomUUID(), "huge.iso", "application/octet-stream", null, null, "http", true)));
    var tool = new ExtractedFilesTool(lookup);

    var all = tool.run(CTX, JSON.readTree("{}"));
    assertThat(all.summary()).isEqualTo("2 files, 2.50 KB");
    var exes = tool.run(CTX, JSON.readTree("{\"mimeType\":\"dosexec\",\"transfersOnly\":true}"));
    assertThat(exes.summary()).startsWith("1 file");
    assertThat(JSON.writeValueAsString(exes.data())).contains("http://evil.example/update.exe").contains("\"foundBy\":\"http\"");
    assertThat(tool.run(CTX, JSON.readTree("{\"name\":\".pdf\"}")).summary()).isEqualTo("no files matching");
  }
}
