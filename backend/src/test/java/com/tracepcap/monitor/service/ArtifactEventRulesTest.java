package com.tracepcap.monitor.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.monitor.entity.NetworkChangeEventEntity.Severity;
import org.junit.jupiter.api.Test;

class ArtifactEventRulesTest {

  @Test
  void scriptingAgentsAreFlagged_browsersAndApps_areNot() {
    assertThat(ArtifactEventRules.scriptAgent("curl/8.4.0")).isTrue();
    assertThat(ArtifactEventRules.scriptAgent("python-requests/2.31.0")).isTrue();
    assertThat(ArtifactEventRules.scriptAgent("Mozilla/5.0 (Windows NT; Windows NT 10.0) WindowsPowerShell/5.1")).isTrue();
    assertThat(ArtifactEventRules.scriptAgent("Go-http-client/1.1")).isTrue();
    assertThat(ArtifactEventRules.scriptAgent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0")).isFalse();
    assertThat(ArtifactEventRules.scriptAgent("okhttp/4.12.0")).as("Android apps use it: too common").isFalse();
    assertThat(ArtifactEventRules.scriptAgent(null)).isFalse();
  }

  @Test
  void aPathIsErroringWhenItFailsMoreThanItWorks_atFiveRequestsOrMore() {
    assertThat(ArtifactEventRules.erroring(9, 0, 9, 0)).isTrue();
    assertThat(ArtifactEventRules.erroring(10, 4, 3, 3)).isTrue();
    assertThat(ArtifactEventRules.erroring(10, 5, 5, 0)).isFalse();
    assertThat(ArtifactEventRules.erroring(4, 0, 4, 0)).as("too few to say").isFalse();
  }

  @Test
  void loginsAreTieredByWhatTheyGive() {
    assertThat(ArtifactEventRules.login("password", "ACCEPTED", false)).isEqualTo(Severity.CRITICAL);
    assertThat(ArtifactEventRules.login("password", "REFUSED", false)).isEqualTo(Severity.WARNING);
    assertThat(ArtifactEventRules.login("hash", "UNKNOWN", false)).isEqualTo(Severity.WARNING);
    assertThat(ArtifactEventRules.login("password", "ACCEPTED", true)).as("anonymous FTP").isNull();
    assertThat(ArtifactEventRules.login("password", "UNKNOWN", false)).isNull();
  }

  @Test
  void aLongIdentityIsHashedToFitTheKey() {
    assertThat(ArtifactEventStore.key("dns-name", "example.com")).isEqualTo("dns-name:example.com");
    String k = ArtifactEventStore.key("web-request", "x".repeat(400));
    assertThat(k).startsWith("web-request:sha256:").hasSize("web-request:sha256:".length() + 64);
  }
}
