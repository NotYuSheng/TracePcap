package com.tracepcap.extraction.service.scan;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

class FileScanServiceTest {

  /** A scanner stubbed to a fixed result, with a toggle for enabled and a throw flag. */
  private static FileScanner scanner(String name, boolean enabled, ScanResult result, boolean throwIt) {
    return scanner(name, enabled, result, throwIt, name + "-v1");
  }

  private static FileScanner scanner(
      String name, boolean enabled, ScanResult result, boolean throwIt, String fingerprint) {
    return new FileScanner() {
      @Override public String name() { return name; }
      @Override public boolean enabled() { return enabled; }
      @Override public ScanResult scan(String sha256, byte[] data) {
        if (throwIt) throw new IllegalStateException("boom");
        return result;
      }
      @Override public String fingerprint() { return fingerprint; }
    };
  }

  @Test
  void anyMaliciousVerdictWins_andShortCircuits() {
    // clean scanner first, malicious second: the malicious verdict is the result.
    var svc = new FileScanService(List.of(
        scanner("a", true, ScanResult.clean(), false),
        scanner("b", true, ScanResult.malicious("ClamAV: Eicar"), false)));
    ScanResult r = svc.scan("sha", new byte[] {1});
    assertThat(r.isMalicious()).isTrue();
    assertThat(r.detail()).isEqualTo("ClamAV: Eicar");
  }

  @Test
  void aCleanOpinionIsKeptWhenNothingStronger() {
    var svc = new FileScanService(List.of(
        scanner("off", false, ScanResult.malicious("x"), false), // disabled: ignored
        scanner("clean", true, ScanResult.clean(), false),
        scanner("quiet", true, ScanResult.unknown(), false)));
    assertThat(svc.scan("sha", new byte[] {1}).verdict()).isEqualTo(ScanResult.CLEAN);
  }

  @Test
  void noEnabledOpinion_isUnknown_soTheFileStoresANullVerdict() {
    var svc = new FileScanService(List.of(
        scanner("off", false, ScanResult.malicious("x"), false),
        scanner("quiet", true, ScanResult.unknown(), false)));
    assertThat(svc.scan("sha", new byte[] {1}).hasOpinion()).isFalse();
  }

  @Test
  void aScannerThatThrows_isIgnored_notFatal() {
    var svc = new FileScanService(List.of(
        scanner("boom", true, null, true),
        scanner("clean", true, ScanResult.clean(), false)));
    assertThat(svc.scan("sha", new byte[] {1}).verdict()).isEqualTo(ScanResult.CLEAN);
  }

  @Test
  void aFailedScanner_makesTheScanIncomplete_butASkipDoesNot() {
    var failed = new FileScanService(List.of(
        scanner("clean", true, ScanResult.clean(), false),
        scanner("down", true, ScanResult.unknown(), false)));
    assertThat(failed.scanAll("sha", new byte[] {1}).complete()).isFalse();
    assertThat(failed.scanAll("sha", new byte[] {1}).result().verdict()).isEqualTo(ScanResult.CLEAN);

    var skipped = new FileScanService(List.of(
        scanner("clean", true, ScanResult.clean(), false),
        scanner("too-big", true, ScanResult.skipped(), false)));
    assertThat(skipped.scanAll("sha", new byte[] {1}).complete()).isTrue();
  }

  @Test
  void aMaliciousVerdict_isCompleteEvenIfALaterScannerWouldFail() {
    var svc = new FileScanService(List.of(
        scanner("hash", true, ScanResult.malicious("Known malware: X"), false),
        scanner("down", true, ScanResult.unknown(), false)));
    var out = svc.scanAll("sha", new byte[] {1});
    assertThat(out.complete()).isTrue();
    assertThat(out.result().isMalicious()).isTrue();
  }

  @Test
  void aThrowingScanner_makesTheScanIncomplete() {
    var svc = new FileScanService(List.of(scanner("boom", true, null, true)));
    assertThat(svc.scanAll("sha", new byte[] {1}).complete()).isFalse();
  }

  @Test
  void signature_isNoneWithNoScannerOn() {
    var svc = new FileScanService(List.of(scanner("off", false, ScanResult.clean(), false)));
    assertThat(svc.signature()).contains(FileScanService.NONE);
  }

  @Test
  void signature_changesWithAFingerprint_andIsEmptyWhenOneCantBeTold() {
    long[] now = {0};
    var a = new FileScanService(List.of(scanner("x", true, ScanResult.clean(), false, "v1")), () -> now[0]);
    var b = new FileScanService(List.of(scanner("x", true, ScanResult.clean(), false, "v2")), () -> now[0]);
    assertThat(a.signature()).get().asString().hasSize(64);
    assertThat(a.signature()).isNotEqualTo(b.signature());
    var down = new FileScanService(List.of(scanner("clamav", true, ScanResult.clean(), false, null)));
    assertThat(down.signature()).isEmpty();
  }

  @Test
  void signature_isReusedForAWhile_thenRecomputed() {
    long[] now = {0};
    String[] fp = {"v1"};
    FileScanner s = new FileScanner() {
      @Override public String name() { return "x"; }
      @Override public boolean enabled() { return true; }
      @Override public ScanResult scan(String sha256, byte[] data) { return ScanResult.clean(); }
      @Override public String fingerprint() { return fp[0]; }
    };
    var svc = new FileScanService(List.of(s), () -> now[0]);
    var first = svc.signature();
    fp[0] = "v2";
    now[0] = 10_000;
    assertThat(svc.signature()).isEqualTo(first); // within the TTL: cached
    now[0] = 31_000;
    assertThat(svc.signature()).isNotEqualTo(first);
  }

  @Test
  void anEnabledScanner_isReflectedByAnyEnabled() {
    assertThat(new FileScanService(List.of(scanner("off", false, ScanResult.clean(), false))).anyEnabled())
        .isFalse();
    assertThat(new FileScanService(List.of(scanner("on", true, ScanResult.clean(), false))).anyEnabled())
        .isTrue();
  }
}
