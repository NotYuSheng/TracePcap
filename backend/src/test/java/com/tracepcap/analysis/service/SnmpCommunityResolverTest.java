package com.tracepcap.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import java.util.List;
import org.junit.jupiter.api.Test;

/** SNMP v1/v2c communities as credentials (#1462). */
class SnmpCommunityResolverTest {

  /** A row as the pass reads it: frame, time, src, sport, dst, dport, version, community, PDU, error. */
  private static String[] row(int frame, String src, int sport, String dst, int dport, String version,
      String community, String pdu) {
    return new String[] {String.valueOf(frame), "1730000000." + frame, src, String.valueOf(sport), dst,
        String.valueOf(dport), version, community, pdu, "0"};
  }

  private static String describe(CredentialResolverService.Credential c) {
    return c.mechanism() + " " + c.secret() + " " + c.clientIp() + "->" + c.serverIp() + ":" + c.serverPort()
        + " " + c.outcome() + " x" + c.count();
  }

  @Test
  void anAnsweredRequestIsAccepted_anUnansweredOneUnknown_aSetAndATrapNamedSo() {
    var s = new SnmpCommunityResolver.State();
    s.accept(row(1, "10.0.0.9", 50161, "10.0.0.254", 161, "1", "public", "0"));
    s.accept(row(2, "10.0.0.254", 161, "10.0.0.9", 50161, "1", "public", "2"));
    s.accept(row(3, "10.0.0.9", 50162, "10.0.0.254", 161, "1", "private", "3"));
    s.accept(row(4, "10.0.0.254", 161, "10.0.0.9", 50162, "1", "private", "2"));
    s.accept(row(5, "10.0.0.9", 50163, "10.0.0.60", 161, "0", "s3cr3t", "0"));
    s.accept(row(6, "10.0.0.254", 50999, "10.0.0.9", 162, "1", "traps", "7"));
    assertThat(s.finish()).extracting(SnmpCommunityResolverTest::describe).containsExactly(
        "v2c public 10.0.0.9->10.0.0.254:161 ACCEPTED x1",
        "v2c Set private 10.0.0.9->10.0.0.254:161 ACCEPTED x1",
        "v1 s3cr3t 10.0.0.9->10.0.0.60:161 UNKNOWN x1",
        "v2c trap traps 10.0.0.254->10.0.0.9:162 UNKNOWN x1");
    assertThat(s.finish()).allSatisfy(c -> {
      assertThat(c.protocol()).isEqualTo("SNMP");
      assertThat(c.username()).isEqualTo("(community)");
    });
  }

  @Test
  void aCommunityPolledAgainIsCounted_onceAcceptedItStaysSo_andAnswersAreNeverCounted() {
    var s = new SnmpCommunityResolver.State();
    for (int i = 0; i < 3; i++) {
      s.accept(row(10 + 2 * i, "10.0.0.9", 50161 + i, "10.0.0.254", 161, "1", "public", "0"));
      if (i == 0) s.accept(row(11, "10.0.0.254", 161, "10.0.0.9", 50161, "1", "public", "2"));
    }
    assertThat(s.finish()).extracting(SnmpCommunityResolverTest::describe)
        .containsExactly("v2c public 10.0.0.9->10.0.0.254:161 ACCEPTED x3");
  }

  @Test
  void anAnswerWithADifferentCommunity_doesNotAcceptTheRequest_andV3IsIgnored() {
    var s = new SnmpCommunityResolver.State();
    s.accept(row(1, "10.0.0.9", 50161, "10.0.0.254", 161, "1", "guess", "0"));
    s.accept(row(2, "10.0.0.254", 161, "10.0.0.9", 50161, "1", "other", "2"));
    s.accept(row(3, "10.0.0.9", 50170, "10.0.0.254", 161, "3", "", "0"));
    s.accept(row(4, "10.0.0.9", 50171, "10.0.0.254", 161, "", "noversion", "0")); // no version: not v1
    assertThat(s.finish()).extracting(SnmpCommunityResolverTest::describe)
        .containsExactly("v2c guess 10.0.0.9->10.0.0.254:161 UNKNOWN x1");
  }

  /** The real tshark pass over snmp-communities.pcap (see its .gen.py): the field names are right. */
  @Test
  void readsTheFixture() throws Exception {
    assumeTrue(new ProcessBuilder("tshark", "-v").start().waitFor() == 0, "tshark not installed");
    List<CredentialResolverService.Credential> found =
        new SnmpCommunityResolver().resolve(new File("src/test/resources/fixtures/snmp-communities.pcap"));
    assertThat(found).extracting(SnmpCommunityResolverTest::describe).containsExactly(
        "v2c public 10.0.0.9->10.0.0.254:161 ACCEPTED x1",
        "v2c Set private 10.0.0.9->10.0.0.254:161 ACCEPTED x1",
        "v1 s3cr3t 10.0.0.9->10.0.0.60:161 UNKNOWN x1",
        "v2c trap traps 10.0.0.254->10.0.0.9:162 UNKNOWN x1");
  }
}
