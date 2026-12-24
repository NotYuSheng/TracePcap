package com.tracepcap.extraction.service.scan;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class YaraScannerTest {

  @TempDir Path tmp;

  @Test
  void noMatchLines_isClean() {
    assertThat(YaraScanner.interpret("").verdict()).isEqualTo(ScanResult.CLEAN);
    assertThat(YaraScanner.interpret("\n  \n").verdict()).isEqualTo(ScanResult.CLEAN);
  }

  @Test
  void matchLines_areMalicious_namingTheRules() {
    ScanResult r = YaraScanner.interpret("Win_Trojan_X /tmp/scan-1.bin\nEvil_Macro /tmp/scan-1.bin\n");
    assertThat(r.isMalicious()).isTrue();
    assertThat(r.detail()).isEqualTo("YARA: Win_Trojan_X, Evil_Macro");
  }

  @Test
  void manyMatches_nameThreeAndCountTheRest() {
    ScanResult r = YaraScanner.interpret("A f\nB f\nC f\nD f\nE f\nA f\n");
    assertThat(r.detail()).isEqualTo("YARA: A, B, C (+2 more)");
  }

  @Test
  void ruleFiles_findsYarAndYaraRecursively_inOrder() throws IOException {
    Files.createDirectories(tmp.resolve("sub"));
    Files.writeString(tmp.resolve("b.yar"), "rule b { condition: true }");
    Files.writeString(tmp.resolve("sub/a.YARA"), "rule a { condition: true }");
    Files.writeString(tmp.resolve("notes.txt"), "not a rule");
    assertThat(YaraScanner.ruleFiles(tmp)).extracting(p -> tmp.relativize(p).toString())
        .containsExactly("b.yar", "sub/a.YARA");
    assertThat(YaraScanner.ruleFiles(tmp.resolve("b.yar"))).hasSize(1);
    assertThat(YaraScanner.ruleFiles(tmp.resolve("notes.txt"))).isEmpty();
  }

  @Test
  void noRulesPath_isOff() {
    var s = new YaraScanner("", tmp.resolve("work").toString(), 5, "yara", "yarac");
    s.load();
    assertThat(s.enabled()).isFalse();
    assertThat(s.scan("sha", new byte[] {1}).hasOpinion()).isFalse();
  }

  @Test
  void missingBinary_failsOpen() throws IOException {
    Path rules = Files.writeString(tmp.resolve("r.yar"), "rule r { condition: true }");
    var s = new YaraScanner(rules.toString(), tmp.resolve("work").toString(), 5,
        "/nonexistent/yara", "/nonexistent/yarac");
    s.load(); // yarac can't run: the scan stays off rather than throwing
    assertThat(s.enabled()).isFalse();
  }

  /** The real engine, where it's installed (the backend image); skipped elsewhere. */
  @Test
  void realYara_matchesAGoodRule_andLeavesOutABrokenFile() throws Exception {
    assumeTrue(onPath("yara") && onPath("yarac"), "yara/yarac not installed");
    Path dir = Files.createDirectories(tmp.resolve("rules"));
    Files.writeString(dir.resolve("good.yar"),
        "rule Test_Marker { strings: $m = \"TRACEPCAP-YARA-TEST\" condition: $m }");
    Files.writeString(dir.resolve("broken.yar"), "rule Broken { condition: nonsense( }");
    var s = new YaraScanner(dir.toString(), tmp.resolve("work").toString(), 10, "yara", "yarac");
    s.load();
    assertThat(s.enabled()).isTrue();
    assertThat(s.ruleFileCount()).isEqualTo(1);
    ScanResult hit = s.scan("sha", "xx TRACEPCAP-YARA-TEST xx".getBytes(StandardCharsets.US_ASCII));
    assertThat(hit.detail()).isEqualTo("YARA: Test_Marker");
    assertThat(s.scan("sha", "nothing here".getBytes(StandardCharsets.US_ASCII)).verdict())
        .isEqualTo(ScanResult.CLEAN);
  }

  private static boolean onPath(String bin) {
    for (String dir : System.getenv().getOrDefault("PATH", "").split(java.io.File.pathSeparator)) {
      if (Files.isExecutable(Path.of(dir, bin))) return true;
    }
    return false;
  }
}
