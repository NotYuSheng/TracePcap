package com.tracepcap.extraction.service.scan;

import jakarta.annotation.PostConstruct;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

/**
 * Scans a file's bytes with operator-supplied YARA rules (#1488). Off by default: no rules ship with
 * the image, and the scan runs only when {@code YARA_RULES_PATH} names a {@code .yar}/{@code .yara}
 * file or a folder of them (searched recursively). Fully offline — nothing is fetched.
 *
 * <p>At startup each rule file is test-compiled on its own with {@code yarac}; a file that doesn't
 * compile is logged and left out, so one broken rule never disables the rest (as with an imported
 * Suricata ruleset, #600). The good files are then compiled together once, and every extracted file
 * is matched against that compiled set with {@code yara -C}. A match is a {@code malicious} verdict
 * naming the rules, so point this at detection rules, not informational ones.
 *
 * <p>Like every scanner it fails open: a timeout, a crash or a missing binary leaves the file
 * unscanned and never blocks it from being stored.
 */
@Slf4j
@Component
@Order(10)
public class YaraScanner implements FileScanner {

  /** Rule names listed in the verdict; the rest are counted so the detail column stays short. */
  private static final int MAX_NAMED_RULES = 3;

  private final String rulesPath;
  private final Path workDir;
  private final int timeoutSeconds;
  private final String yaraBin;
  private final String yaracBin;

  /** The compiled rule set in use, or null when the scan is off. */
  private volatile Path compiled;

  private volatile int ruleFiles;

  /** SHA-256 of the compiled rules, so changed rules mean a rescan. */
  private volatile String fingerprint;

  public YaraScanner(
      @Value("${tracepcap.scan.yara.rules-path:}") String rulesPath,
      @Value("${tracepcap.scan.yara.work-dir:/tmp/tracepcap-yara}") String workDir,
      @Value("${tracepcap.scan.yara.timeout-seconds:30}") int timeoutSeconds,
      @Value("${tracepcap.scan.yara.binary:yara}") String yaraBin,
      @Value("${tracepcap.scan.yara.compiler:yarac}") String yaracBin) {
    this.rulesPath = rulesPath;
    this.workDir = Path.of(workDir);
    this.timeoutSeconds = timeoutSeconds;
    this.yaraBin = yaraBin;
    this.yaracBin = yaracBin;
  }

  @PostConstruct
  void load() {
    if (rulesPath == null || rulesPath.isBlank()) {
      log.info("YARA scan: no YARA_RULES_PATH set; the YARA scan is off");
      return;
    }
    Path root = Path.of(rulesPath);
    List<Path> candidates;
    try {
      candidates = ruleFiles(root);
    } catch (IOException e) {
      log.warn("YARA scan: couldn't read {}: {}; the YARA scan is off", rulesPath, e.getMessage());
      return;
    }
    if (candidates.isEmpty()) {
      log.warn("YARA scan: no .yar/.yara files under {}; the YARA scan is off", rulesPath);
      return;
    }
    try {
      Files.createDirectories(workDir);
      List<Path> good = new ArrayList<>();
      Path probe = workDir.resolve("probe.yarc");
      for (Path rule : candidates) {
        Result r = run(List.of(yaracBin, "-w", rule.toString(), probe.toString()));
        if (r.ok()) {
          good.add(rule);
        } else {
          log.warn("YARA scan: {} doesn't compile, leaving it out: {}", rule, r.firstErrorLine());
        }
      }
      Files.deleteIfExists(probe);
      if (good.isEmpty()) {
        log.warn("YARA scan: none of the {} rule file(s) under {} compile; the YARA scan is off",
            candidates.size(), rulesPath);
        return;
      }
      Path out = workDir.resolve("rules.yarc");
      List<String> cmd = new ArrayList<>(List.of(yaracBin, "-w"));
      good.forEach(p -> cmd.add(p.toString()));
      cmd.add(out.toString());
      Result all = run(cmd);
      if (!all.ok()) {
        // Files that compile alone can still clash together (a rule name defined twice).
        log.warn("YARA scan: the rule files don't compile together ({}); the YARA scan is off",
            all.firstErrorLine());
        return;
      }
      fingerprint = sha256Hex(Files.readAllBytes(out));
      compiled = out;
      ruleFiles = good.size();
      log.info("YARA scan: on, {} rule file(s) from {} ({} left out)",
          good.size(), rulesPath, candidates.size() - good.size());
    } catch (IOException e) {
      log.warn("YARA scan: couldn't compile rules ({}); the YARA scan is off", e.getMessage());
    }
  }

  /** A single rule file, or every .yar/.yara file under a folder, in a stable order. */
  static List<Path> ruleFiles(Path root) throws IOException {
    if (Files.isRegularFile(root)) return isRuleFile(root) ? List.of(root) : List.of();
    if (!Files.isDirectory(root)) throw new IOException("not a file or folder");
    try (Stream<Path> walk = Files.walk(root)) {
      return walk.filter(Files::isRegularFile).filter(YaraScanner::isRuleFile).sorted().toList();
    }
  }

  private static boolean isRuleFile(Path p) {
    String n = p.getFileName().toString().toLowerCase(Locale.ROOT);
    return n.endsWith(".yar") || n.endsWith(".yara");
  }

  @Override
  public String name() {
    return "yara";
  }

  @Override
  public boolean enabled() {
    return compiled != null;
  }

  @Override
  public String fingerprint() {
    return fingerprint;
  }

  private static String sha256Hex(byte[] bytes) {
    try {
      return java.util.HexFormat.of()
          .formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(bytes));
    } catch (java.security.NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  @Override
  public ScanResult scan(String sha256, byte[] data) {
    Path rules = compiled;
    if (rules == null) return ScanResult.unknown();
    if (data == null || data.length == 0) return ScanResult.skipped();
    Path target = null;
    try {
      target = Files.createTempFile(workDir, "scan-", ".bin");
      Files.write(target, data);
      Result r =
          run(List.of(yaraBin, "-C", "-w", "-a", String.valueOf(timeoutSeconds),
              rules.toString(), target.toString()));
      if (!r.ok()) {
        log.warn("YARA scan: yara failed ({}); leaving this file unscanned", r.firstErrorLine());
        return ScanResult.unknown();
      }
      return interpret(r.stdout());
    } catch (IOException e) {
      log.warn("YARA scan: couldn't run yara ({}); leaving this file unscanned", e.getMessage());
      return ScanResult.unknown();
    } finally {
      if (target != null) {
        try {
          Files.deleteIfExists(target);
        } catch (IOException ignored) {
          // a leftover temp file in the work dir is harmless
        }
      }
    }
  }

  /**
   * yara prints one line per matching rule, {@code <rule> <path>}. No lines: clean. Otherwise a
   * malicious verdict naming the first few rules.
   */
  static ScanResult interpret(String stdout) {
    Set<String> rules = new LinkedHashSet<>();
    for (String line : stdout.split("\\R")) {
      String t = line.trim();
      if (t.isEmpty()) continue;
      int sp = t.indexOf(' ');
      rules.add(sp > 0 ? t.substring(0, sp) : t);
    }
    if (rules.isEmpty()) return ScanResult.clean();
    List<String> named = rules.stream().limit(MAX_NAMED_RULES).toList();
    String detail = "YARA: " + String.join(", ", named);
    if (rules.size() > named.size()) detail += " (+" + (rules.size() - named.size()) + " more)";
    return ScanResult.malicious(detail);
  }

  private record Result(int exit, String stdout, String stderr) {
    boolean ok() {
      return exit == 0;
    }

    String firstErrorLine() {
      String s = stderr.isBlank() ? stdout : stderr;
      String first = s.strip().lines().findFirst().orElse("exit " + exit);
      return first.length() > 200 ? first.substring(0, 200) : first;
    }
  }

  /**
   * Runs a command with its output going to temp files, not pipes: a process can't stall on a full
   * pipe, and the wait below bounds it even if it hangs.
   */
  private Result run(List<String> cmd) throws IOException {
    Files.createDirectories(workDir);
    Path out = Files.createTempFile(workDir, "out-", ".txt");
    Path err = Files.createTempFile(workDir, "err-", ".txt");
    try {
      Process p =
          new ProcessBuilder(cmd)
              .redirectOutput(out.toFile())
              .redirectError(err.toFile())
              .start();
      try {
        if (!p.waitFor(timeoutSeconds + 5L, TimeUnit.SECONDS)) {
          p.destroyForcibly();
          return new Result(-1, "", "timed out after " + (timeoutSeconds + 5) + "s");
        }
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        p.destroyForcibly();
        return new Result(-1, "", "interrupted");
      }
      return new Result(
          p.exitValue(),
          Files.readString(out, StandardCharsets.UTF_8),
          Files.readString(err, StandardCharsets.UTF_8));
    } finally {
      Files.deleteIfExists(out);
      Files.deleteIfExists(err);
    }
  }

  int ruleFileCount() {
    return ruleFiles;
  }
}
