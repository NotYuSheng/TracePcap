package com.tracepcap.analysis.spi;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** Reading a stored alert label's severity and signature (#452). */
class IdsAlertLabelTest {

  @Test
  void readsLevelAndSignature_inEitherStoredSpelling() {
    assertThat(IdsAlertLookup.levelOf("ET MALWARE STRRAT CnC Checkin (sid:2030358, sev:1)")).isEqualTo(1);
    assertThat(IdsAlertLookup.levelOf("ET MALWARE STRRAT CnC Checkin (sid:2030358 sev:1)")).isEqualTo(1);
    assertThat(IdsAlertLookup.signatureOf("ET MALWARE STRRAT CnC Checkin (sid:2030358, sev:1)"))
        .isEqualTo("ET MALWARE STRRAT CnC Checkin");
    assertThat(IdsAlertLookup.sidOf("ET MALWARE STRRAT CnC Checkin (sid:2030358, sev:1)")).isEqualTo(2030358L);
  }

  @Test
  void informationalIsNotARisk_unknownStillIs() {
    assertThat(IdsAlertLookup.isRisk("ET POLICY curl User-Agent Outbound (sid:2013028, sev:3)")).isFalse();
    assertThat(IdsAlertLookup.isRisk("ET SCAN Nmap (sid:1, sev:2)")).isTrue();
    assertThat(IdsAlertLookup.isRisk("Something odd")).isTrue();
    assertThat(IdsAlertLookup.levelOf(null)).isZero();
  }
}
