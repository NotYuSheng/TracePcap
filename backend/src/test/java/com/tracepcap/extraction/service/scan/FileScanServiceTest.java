package com.tracepcap.extraction.service.scan;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;

class FileScanServiceTest {

  /** A scanner stubbed to a fixed result, with a toggle for enabled and a throw flag. */
  private static FileScanner scanner(String name, boolean enabled, ScanResult result, boolean throwIt) {
    return new FileScanner() {
      @Override public String name() { return name; }
      @Override public boolean enabled() { return enabled; }
      @Override public ScanResult scan(String sha256, byte[] data) {
        if (throwIt) throw new IllegalStateException("boom");
        return result;
      }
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
  void anEnabledScanner_isReflectedByAnyEnabled() {
    assertThat(new FileScanService(List.of(scanner("off", false, ScanResult.clean(), false))).anyEnabled())
        .isFalse();
    assertThat(new FileScanService(List.of(scanner("on", true, ScanResult.clean(), false))).anyEnabled())
        .isTrue();
  }
}
