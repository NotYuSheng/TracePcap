package com.tracepcap.knowledge.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.knowledge.service.IndicatorService.Indicator;
import com.tracepcap.knowledge.service.IndicatorService.Type;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** A capture's indicators as STIX 2.1 and CSV (#1489). */
class IndicatorFormatsTest {

  private static final Instant T0 = Instant.parse("2026-11-10T09:00:00Z");
  private static final Instant T1 = Instant.parse("2026-11-10T10:30:00Z");
  private static final UUID FILE = UUID.fromString("7d5ee007-7e2e-4660-9391-560b720309bd");

  private static Indicator c2() {
    return new Indicator(Type.IPV4_ADDR, "93.152.209.36", 90, List.of("C2, from an IDS rule"), T0, T1,
        List.of("NetSupport RAT"), List.of("T1219"));
  }

  @SuppressWarnings("unchecked")
  @Test
  void theBundleHasAnIndicatorASightingAndTheRelationshipsToMalwareAndTechniques() {
    Map<String, Object> bundle = IndicatorFormats.stixBundle(FILE, "x.pcap", List.of(c2()), T1);
    List<Map<String, Object>> objects = (List<Map<String, Object>>) bundle.get("objects");
    assertThat(objects).extracting(o -> o.get("type"))
        .containsExactly("identity", "indicator", "sighting", "malware", "attack-pattern", "relationship", "relationship");
    Map<String, Object> ind = objects.get(1);
    assertThat(ind.get("pattern")).isEqualTo("[ipv4-addr:value = '93.152.209.36']");
    assertThat(ind.get("confidence")).isEqualTo(90);
    assertThat(ind.get("valid_from")).isEqualTo("2026-11-10T09:00:00.000Z");
    assertThat(objects.get(2)).containsEntry("sighting_of_ref", ind.get("id"))
        .containsEntry("first_seen", "2026-11-10T09:00:00.000Z").containsEntry("last_seen", "2026-11-10T10:30:00.000Z");
    assertThat(objects.get(4).get("external_references").toString()).contains("external_id=T1219");
    objects.forEach(o -> assertThat(o.get("spec_version")).isEqualTo("2.1"));
  }

  @SuppressWarnings("unchecked")
  @Test
  void exportingTwiceGivesTheSameObjectIds() {
    var a = (List<Map<String, Object>>) IndicatorFormats.stixBundle(FILE, "x.pcap", List.of(c2()), T0).get("objects");
    var b = (List<Map<String, Object>>) IndicatorFormats.stixBundle(FILE, "x.pcap", List.of(c2()), T1).get("objects");
    assertThat(a).extracting(o -> o.get("id")).isEqualTo(b.stream().map(o -> o.get("id")).toList());
    assertThat(IndicatorFormats.uuid5("x").version()).isEqualTo(5);
  }

  @Test
  void patternsEscapeQuotesAndFingerprintsUseACustomObject() {
    assertThat(IndicatorFormats.pattern(new Indicator(Type.URL, "http://a/b'c", 50, List.of(), null, null, List.of(), List.of())))
        .isEqualTo("[url:value = 'http://a/b\\'c']");
    assertThat(IndicatorFormats.pattern(new Indicator(Type.FILE_SHA256, "ab", 60, List.of(), null, null, List.of(), List.of())))
        .isEqualTo("[file:hashes.'SHA-256' = 'ab']");
    assertThat(IndicatorFormats.pattern(new Indicator(Type.JA3, "e7d7", 70, List.of(), null, null, List.of(), List.of())))
        .isEqualTo("[x-tls-fingerprint:ja3 = 'e7d7']");
  }

  @Test
  void csvQuotesWhatItMust_andDefusesFormulas() {
    String csv = IndicatorFormats.csv(List.of(
        c2(),
        new Indicator(Type.URL, "=HYPERLINK(\"x\")", 50, List.of("a, b"), null, null, List.of(), List.of())));
    assertThat(csv.lines().toList()).containsExactly(
        "type,value,confidence,first_seen,last_seen,malware,techniques,sources",
        "ipv4,93.152.209.36,90,2026-11-10T09:00:00.000Z,2026-11-10T10:30:00.000Z,NetSupport RAT,T1219,C2, from an IDS rule"
            .replace("C2, from an IDS rule", "\"C2, from an IDS rule\""),
        "url,\"'=HYPERLINK(\"\"x\"\")\",50,,,,,\"a, b\"");
  }

  /** STIX: an object's created never changes between versions; a re-export moves only modified. */
  @SuppressWarnings("unchecked")
  @Test
  void aReExportKeepsCreated_andMovesModified() {
    var a = (List<Map<String, Object>>) IndicatorFormats.stixBundle(FILE, "x.pcap", List.of(c2()), T1).get("objects");
    var b = (List<Map<String, Object>>) IndicatorFormats.stixBundle(FILE, "x.pcap", List.of(c2()), T1.plusSeconds(86400)).get("objects");
    for (int k = 0; k < a.size(); k++) {
      assertThat(b.get(k).get("created")).isEqualTo(a.get(k).get("created"));
      assertThat(b.get(k).get("modified")).isNotEqualTo(a.get(k).get("modified"));
    }
    assertThat(a.get(1).get("created")).isEqualTo("2026-11-10T09:00:00.000Z"); // the indicator: its first sighting
  }

  @Test
  void aLeadingTabIsDefusedToo() {
    assertThat(IndicatorFormats.cell("\t=cmd")).isEqualTo("'\t=cmd");
  }
}
