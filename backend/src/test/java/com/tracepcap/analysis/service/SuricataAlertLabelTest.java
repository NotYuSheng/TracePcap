package com.tracepcap.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.analysis.entity.ConversationEntity;
import com.tracepcap.analysis.spi.IdsAlertLookup;
import org.junit.jupiter.api.Test;

/** A stored alert label keeps its severity however long the signature (#452). */
class SuricataAlertLabelTest {

  @Test
  void aLongSignatureIsShortened_neverTheSidAndSeverity() {
    String label = SuricataService.formatAlert("ET POLICY " + "x".repeat(900), 2013028, 3);
    assertThat(label).hasSizeLessThanOrEqualTo(ConversationEntity.SURICATA_ALERT_MAX_LENGTH)
        .endsWith("(sid:2013028 sev:3)");
    assertThat(IdsAlertLookup.levelOf(label)).isEqualTo(3);
    assertThat(IdsAlertLookup.isRisk(label)).isFalse();
  }

  @Test
  void aShortOneIsUnchanged_commasBecomeSemicolons() {
    assertThat(SuricataService.formatAlert("ET MALWARE X, Y", 1, 1)).isEqualTo("ET MALWARE X; Y (sid:1 sev:1)");
  }
}
