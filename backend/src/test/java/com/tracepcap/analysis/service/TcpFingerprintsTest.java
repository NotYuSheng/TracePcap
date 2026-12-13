package com.tracepcap.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.analysis.service.TcpFingerprints.Observation;
import com.tracepcap.analysis.service.TcpFingerprints.Side;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** Passive OS fingerprints, matched the way p0f does it (#1487). */
class TcpFingerprintsTest {

  private static Observation syn(int ttl, int mss, int window, Integer scale, List<String> layout, Set<String> quirks) {
    return new Observation(Side.REQUEST, 4, ttl, 0, mss, window, scale, layout, quirks, false);
  }

  @Test
  void bothFilesLoad_oursFirst() {
    var all = TcpFingerprints.bundled();
    assertThat(all).hasSizeGreaterThan(150);
    assertThat(all.get(0).source()).isEqualTo("tracepcap");
    assertThat(all).anySatisfy(s -> assertThat(s.source()).isEqualTo("p0f"));
  }

  @Test
  void aWindows10SynMatchesOurs_afterSomeHops() {
    var o = syn(118, 1460, 64240, 8, List.of("mss", "nop", "ws", "nop", "nop", "sok"), Set.of("df", "id+"));
    var m = TcpFingerprints.match(o, TcpFingerprints.bundled());
    assertThat(m).isNotNull();
    assertThat(m.label()).isEqualTo("Windows 10 or 11");
    assertThat(m.fuzzy()).isFalse();
    assertThat(m.confidence()).isEqualTo(80);
  }

  @Test
  void windowFormsAndTheEndOfOptionsPadMatch() {
    var sigs = TcpFingerprints.parse(List.of(
        "[tcp:request]",
        "label = s:unix:Test:mss",
        "sig = *:64:0:*:mss*20,10:mss,sok,ts,nop,ws:df,id+:0",
        "label = g:unix:Test:modulo",
        "sig = *:64:0:*:%8192,*:mss,nop,ws,nop,nop,ts,sok,eol+1:df,id+:0"), "test");
    var a = syn(64, 1460, 29200, 10, List.of("mss", "sok", "ts", "nop", "ws"), Set.of("df", "id+"));
    assertThat(TcpFingerprints.match(a, sigs).label()).isEqualTo("Test mss");
    var b = syn(60, 1460, 16384, 3, List.of("mss", "nop", "ws", "nop", "nop", "ts", "sok", "eol+0"), Set.of("df", "id+"));
    var m = TcpFingerprints.match(b, sigs);
    assertThat(m.label()).isEqualTo("Test modulo");
    assertThat(m.confidence()).isEqualTo(45); // not ours (65), generic (-20), exact
  }

  @Test
  void aTtlTooFarBelowTheSignaturesIsNoMatch_andQuirksOnlyMakeItFuzzy() {
    var sigs = TcpFingerprints.parse(List.of("[tcp:request]", "label = s:win:Windows:7",
        "sig = *:128:0:*:8192,8:mss,nop,ws,nop,nop,sok:df,id+:0"), "test");
    var far = syn(80, 1460, 8192, 8, List.of("mss", "nop", "ws", "nop", "nop", "sok"), Set.of("df", "id+"));
    assertThat(TcpFingerprints.match(far, sigs)).isNull(); // 48 hops
    var noDf = syn(125, 1460, 8192, 8, List.of("mss", "nop", "ws", "nop", "nop", "sok"), Set.of());
    assertThat(TcpFingerprints.match(noDf, sigs).fuzzy()).isTrue();
  }

  @Test
  void theObservationsSignatureUsesP0fsNotation() {
    var o = syn(61, 1460, 64240, 7, List.of("mss", "sok", "ts", "nop", "ws"), Set.of("id+", "df"));
    assertThat(o.signature()).isEqualTo("4:64:0:1460:64240,7:mss,sok,ts,nop,ws:df,id+:0");
  }
}
