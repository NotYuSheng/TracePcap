package com.tracepcap.signatures.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.analysis.service.PcapParserService.ConversationInfo;
import com.tracepcap.signatures.dto.DetectionRuleRequest;
import com.tracepcap.signatures.dto.DetectionRuleRequest.Match;
import com.tracepcap.signatures.entity.DetectionRuleEntity;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** A detection rule that names the protocol of what it matches (#358). */
class RuleNamedProtocolTest {

  private static DetectionRuleEntity rule(String name, String protocol) {
    DetectionRuleEntity r = new DetectionRuleEntity();
    r.setId(UUID.randomUUID());
    r.setName(name);
    r.setProtocolName(protocol);
    return r;
  }

  private static ConversationInfo conv(String app) {
    ConversationInfo c = new ConversationInfo();
    c.setEntityId(UUID.randomUUID());
    c.setAppName(app);
    return c;
  }

  @Test
  void theFirstRuleByName_namesIt_andNdpisNameIsKept() {
    ConversationInfo unknown = conv("Unknown");
    ConversationInfo http = conv("HTTP");
    ConversationInfo other = conv("DNS");
    DetectionRuleEntity zeta = rule("zeta telemetry", "ZetaProto");
    DetectionRuleEntity acme = rule("acme telemetry", "AcmeTelemetry");
    DetectionRuleEntity alertOnly = rule("alert only", null);
    Map<UUID, List<UUID>> matched = Map.of(
        zeta.getId(), List.of(unknown.getEntityId(), http.getEntityId()),
        acme.getId(), List.of(unknown.getEntityId()),
        alertOnly.getId(), List.of(other.getEntityId()));

    CustomSignatureService.nameProtocols(List.of(zeta, acme, alertOnly), matched,
        Map.of(unknown.getEntityId(), unknown, http.getEntityId(), http, other.getEntityId(), other));

    assertThat(unknown.getAppName()).isEqualTo("AcmeTelemetry");
    assertThat(unknown.getNdpiAppName()).isEqualTo("Unknown");
    assertThat(unknown.getAppNamedBy()).isEqualTo("acme telemetry");
    assertThat(http.getAppName()).isEqualTo("ZetaProto");
    assertThat(http.getNdpiAppName()).isEqualTo("HTTP");
    assertThat(other.getAppName()).as("a rule without a protocol name leaves it").isEqualTo("DNS");
    assertThat(other.getAppNamedBy()).isNull();
  }

  @Test
  void theYamlFile_carriesTheProtocolName() {
    var req = DetectionRuleRequest.builder().name("acme").severity("low")
        .match(Match.builder().dstPort(7777).build()).protocolName("AcmeTelemetry").build();
    Map<String, Object> yaml = RuleCodec.toYamlMap(req, null);
    assertThat(yaml).containsEntry("protocol_name", "AcmeTelemetry");
    var parsed = RuleCodec.parseYaml("signatures:\n  - name: acme\n    severity: low\n    protocol_name: AcmeTelemetry\n    match:\n      dstPort: 7777\n");
    assertThat(parsed.get(0).rule().getProtocolName()).isEqualTo("AcmeTelemetry");
  }
}
