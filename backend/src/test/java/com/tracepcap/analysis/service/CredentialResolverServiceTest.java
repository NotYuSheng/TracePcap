package com.tracepcap.analysis.service;

import static com.tracepcap.analysis.service.CredentialResolverService.ACCEPTED;
import static com.tracepcap.analysis.service.CredentialResolverService.REFUSED;
import static com.tracepcap.analysis.service.CredentialResolverService.UNKNOWN;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.tracepcap.analysis.service.CredentialResolverService.Credential;
import java.io.File;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/** Cleartext logins and whether they worked (#1528). */
class CredentialResolverServiceTest {

  private static boolean tshark() {
    try {
      return new ProcessBuilder("tshark", "--version").start().waitFor() == 0;
    } catch (Exception e) {
      return false;
    }
  }

  @Test
  void findsEachLoginInTheFixtureWithItsOutcome() {
    assumeTrue(tshark(), "tshark not installed");
    List<Credential> all = new CredentialResolverService().resolve(new File("src/test/resources/fixtures/credentials.pcap"));
    Map<String, Credential> byUser = all.stream().collect(Collectors.toMap(Credential::username, Function.identity()));

    assertThat(byUser).containsOnlyKeys("alice", "bob", "ftpuser", "admin", "anonymous", "carol", "dave", "erin", "frank",
        "gina");
    assertThat(byUser.get("gina").mechanism()).as("AUTH PLAIN, credentials on their own line").isEqualTo("AUTH PLAIN");
    assertThat(byUser.get("gina").secret()).isEqualTo("pw9");
    assertThat(byUser.get("gina").outcome()).isEqualTo(ACCEPTED);

    Credential alice = byUser.get("alice");
    assertThat(alice.protocol()).isEqualTo("HTTP");
    assertThat(alice.mechanism()).isEqualTo("Basic");
    assertThat(alice.secret()).isEqualTo("Wonderland1");
    assertThat(alice.outcome()).isEqualTo(ACCEPTED);
    assertThat(alice.target()).isEqualTo("intranet.example");
    assertThat(alice.clientIp()).isEqualTo("10.1.0.10");
    assertThat(alice.serverIp()).isEqualTo("10.1.0.80");
    assertThat(alice.serverPort()).isEqualTo(80);
    assertThat(byUser.get("bob").outcome()).isEqualTo(REFUSED);

    assertThat(byUser.get("ftpuser").secret()).isEqualTo("s3cret!");
    assertThat(byUser.get("ftpuser").outcome()).isEqualTo(ACCEPTED);
    assertThat(byUser.get("admin").outcome()).isEqualTo(REFUSED);
    assertThat(byUser.get("anonymous").anonymous()).isTrue();
    assertThat(byUser.get("ftpuser").anonymous()).isFalse();

    assertThat(byUser.get("carol").protocol()).isEqualTo("POP3");
    assertThat(byUser.get("carol").secret()).isEqualTo("popPass9");
    assertThat(byUser.get("carol").outcome()).isEqualTo(ACCEPTED);

    assertThat(byUser.get("dave").protocol()).isEqualTo("IMAP");
    assertThat(byUser.get("dave").secret()).as("read from the line, not tshark's clipped field").isEqualTo("imapPass7");
    assertThat(byUser.get("dave").outcome()).isEqualTo(ACCEPTED);

    assertThat(byUser.get("erin").mechanism()).isEqualTo("AUTH LOGIN");
    assertThat(byUser.get("erin").secret()).isEqualTo("smtpPass5");
    assertThat(byUser.get("erin").outcome()).isEqualTo(ACCEPTED);
    assertThat(byUser.get("frank").mechanism()).isEqualTo("AUTH PLAIN");
    assertThat(byUser.get("frank").secret()).isEqualTo("plainPass3");
    assertThat(byUser.get("frank").outcome()).isEqualTo(REFUSED);

    assertThat(all).allSatisfy(c -> {
      assertThat(c.firstFrame()).isPositive();
      assertThat(c.firstSeen()).isNotNull();
      assertThat(c.count()).isEqualTo(1);
    });
  }

  /** A row shaped like the pass's output: the given fields set, the rest blank. */
  private static String[] row(int stream, String src, int sport, String dst, int dport, Object... indexAndValue) {
    String[] f = new String[CredentialResolverService.FIELDS.length];
    Arrays.fill(f, "");
    f[0] = "1";
    f[1] = "1730000000.5";
    f[2] = Integer.toString(stream);
    f[3] = src;
    f[4] = Integer.toString(sport);
    f[5] = dst;
    f[6] = Integer.toString(dport);
    for (int i = 0; i < indexAndValue.length; i += 2) f[(int) indexAndValue[i]] = (String) indexAndValue[i + 1];
    return f;
  }

  @Test
  void aRepeatedLoginCountsOnceAndAcceptedOnceMeansItWorks() {
    var state = new CredentialResolverService.State();
    state.accept(row(1, "10.0.0.1", 5000, "10.0.0.2", 21, 9, "USER", 10, "u"));
    state.accept(row(1, "10.0.0.1", 5000, "10.0.0.2", 21, 9, "PASS", 10, "p"));
    state.accept(row(1, "10.0.0.2", 21, "10.0.0.1", 5000, 11, "530"));
    state.accept(row(2, "10.0.0.1", 5001, "10.0.0.2", 21, 9, "USER", 10, "u"));
    state.accept(row(2, "10.0.0.1", 5001, "10.0.0.2", 21, 9, "PASS", 10, "p"));
    state.accept(row(2, "10.0.0.2", 21, "10.0.0.1", 5001, 11, "230"));
    List<Credential> out = state.finish();
    assertThat(out).hasSize(1);
    assertThat(out.get(0).count()).isEqualTo(2);
    assertThat(out.get(0).outcome()).isEqualTo(ACCEPTED);
  }

  @Test
  void aLoginWithNoAnswerIsUnknownAndAnFtpIntermediateReplyIsNotAnAnswer() {
    var state = new CredentialResolverService.State();
    state.accept(row(1, "10.0.0.1", 5000, "10.0.0.2", 21, 9, "USER", 10, "u"));
    state.accept(row(1, "10.0.0.2", 21, "10.0.0.1", 5000, 11, "331"));
    state.accept(row(1, "10.0.0.1", 5000, "10.0.0.2", 21, 9, "PASS", 10, "p"));
    state.accept(row(1, "10.0.0.2", 21, "10.0.0.1", 5000, 11, "332"));
    assertThat(state.finish()).singleElement().extracting(Credential::outcome).isEqualTo(UNKNOWN);
  }

  @Test
  void anHttpInformationalResponseWaitsForTheRealOne() {
    var state = new CredentialResolverService.State();
    state.accept(row(1, "10.0.0.1", 5000, "10.0.0.2", 80, 7, "a:b"));
    state.accept(row(1, "10.0.0.2", 80, "10.0.0.1", 5000, 8, "100"));
    state.accept(row(1, "10.0.0.2", 80, "10.0.0.1", 5000, 8, "401"));
    assertThat(state.finish()).singleElement().extracting(Credential::outcome).isEqualTo(REFUSED);
  }

  @Test
  void imapLoginReadsQuotedStringsAndMatchesItsTaggedAnswer() {
    assertThat(CredentialResolverService.imapTokens("a1 LOGIN \"dave smith\" \"pa ss\\\"7\""))
        .containsExactly("a1", "LOGIN", "dave smith", "pa ss\"7");
    var state = new CredentialResolverService.State();
    state.accept(row(1, "10.0.0.1", 5000, "10.0.0.2", 143, 15, "x9 LOGIN \"dave\" \"secret\""));
    state.accept(row(1, "10.0.0.2", 143, "10.0.0.1", 5000, 16, "* CAPABILITY IMAP4rev1"));
    state.accept(row(1, "10.0.0.2", 143, "10.0.0.1", 5000, 16, "x9 NO [AUTHENTICATIONFAILED] Invalid"));
    Credential c = state.finish().get(0);
    assertThat(c.username()).isEqualTo("dave");
    assertThat(c.secret()).isEqualTo("secret");
    assertThat(c.outcome()).isEqualTo(REFUSED);
  }

  @Test
  void smtpAuthLoginWithTheUserOnTheAuthLineAndPlainOnItsOwnLine() {
    var state = new CredentialResolverService.State();
    // AUTH LOGIN <user>: only the password follows.
    state.accept(row(1, "10.0.0.1", 5000, "10.0.0.2", 25, 17, "AUTH", 18, "LOGIN ZXJpbg=="));
    state.accept(row(1, "10.0.0.1", 5000, "10.0.0.2", 25, 20, "c210cFBhc3M1"));
    state.accept(row(1, "10.0.0.2", 25, "10.0.0.1", 5000, 21, "235"));
    // AUTH PLAIN, then the blob on the next line.
    state.accept(row(2, "10.0.0.1", 5001, "10.0.0.2", 25, 17, "AUTH", 18, "PLAIN"));
    state.accept(row(2, "10.0.0.1", 5001, "10.0.0.2", 25, 23, "AGZyYW5rAHBsYWluUGFzczM="));
    // CRAM-MD5 is not a cleartext password.
    state.accept(row(3, "10.0.0.1", 5002, "10.0.0.2", 25, 17, "AUTH", 18, "CRAM-MD5"));
    state.accept(row(3, "10.0.0.1", 5002, "10.0.0.2", 25, 19, "ZGF2ZSBhYmMxMjM="));
    List<Credential> out = state.finish();
    assertThat(out).extracting(Credential::username, Credential::secret, Credential::outcome)
        .containsExactlyInAnyOrder(
            org.assertj.core.groups.Tuple.tuple("erin", "smtpPass5", ACCEPTED),
            org.assertj.core.groups.Tuple.tuple("frank", "plainPass3", UNKNOWN));
  }

  @Test
  void httpBasicIsAcceptedOnlyBy2xxOr304AndAServerErrorOrRedirectSaysNothing() {
    assertThat(CredentialResolverService.httpOutcome(200)).isEqualTo(ACCEPTED);
    assertThat(CredentialResolverService.httpOutcome(304)).isEqualTo(ACCEPTED);
    assertThat(CredentialResolverService.httpOutcome(401)).isEqualTo(REFUSED);
    assertThat(CredentialResolverService.httpOutcome(407)).isEqualTo(REFUSED);
    assertThat(CredentialResolverService.httpOutcome(302)).isEqualTo(UNKNOWN);
    assertThat(CredentialResolverService.httpOutcome(503)).isEqualTo(UNKNOWN);
    var state = new CredentialResolverService.State();
    state.accept(row(1, "10.0.0.1", 5000, "10.0.0.2", 80, 7, "guess:one"));
    state.accept(row(1, "10.0.0.2", 80, "10.0.0.1", 5000, 8, "503"));
    assertThat(state.finish()).singleElement().extracting(Credential::outcome).isEqualTo(UNKNOWN);
  }

  @Test
  void imapLoginWithLiteralsIsFollowedAcrossItsLines() {
    var state = new CredentialResolverService.State();
    state.accept(row(1, "10.0.0.1", 5000, "10.0.0.2", 143, 15, "a1 LOGIN {4}"));
    state.accept(row(1, "10.0.0.2", 143, "10.0.0.1", 5000, 16, "+ Ready for literal data"));
    state.accept(row(1, "10.0.0.1", 5000, "10.0.0.2", 143, 15, "dave {7}"));
    state.accept(row(1, "10.0.0.1", 5000, "10.0.0.2", 143, 15, "p@ss \"7"));
    state.accept(row(1, "10.0.0.2", 143, "10.0.0.1", 5000, 16, "a1 OK LOGIN completed"));
    // A quoted user and a LITERAL+ password ({n+}: sent without waiting).
    state.accept(row(2, "10.0.0.1", 5001, "10.0.0.2", 143, 15, "b2 LOGIN \"erin\" {3+}"));
    state.accept(row(2, "10.0.0.1", 5001, "10.0.0.2", 143, 15, "abc"));
    assertThat(state.finish()).extracting(Credential::username, Credential::secret, Credential::outcome)
        .containsExactlyInAnyOrder(
            org.assertj.core.groups.Tuple.tuple("dave", "p@ss \"7", ACCEPTED),
            org.assertj.core.groups.Tuple.tuple("erin", "abc", UNKNOWN));
  }

  @Test
  void webTrafficWithoutLoginsFollowsNoStreamsAndAnsweredLoginsAreForgotten() {
    var state = new CredentialResolverService.State();
    for (int i = 0; i < 1000; i++) {
      state.accept(row(i, "10.0.0.2", 80, "10.0.0.1", 5000 + i, 8, "200"));
      state.accept(row(i, "10.0.0.2", 25, "10.0.0.1", 6000 + i, 21, "220"));
    }
    assertThat(state.sessions).as("replies alone start nothing").isEmpty();
    state.accept(row(5000, "10.0.0.1", 7000, "10.0.0.2", 21, 9, "USER", 10, "u"));
    assertThat(state.sessions).hasSize(1);
    state.accept(row(5000, "10.0.0.1", 7000, "10.0.0.2", 21, 9, "PASS", 10, "p"));
    state.accept(row(5000, "10.0.0.2", 21, "10.0.0.1", 7000, 11, "230"));
    assertThat(state.sessions).as("an answered login is forgotten").isEmpty();
    assertThat(state.finish()).singleElement().extracting(Credential::outcome).isEqualTo(ACCEPTED);
  }

  @Test
  void aFailedPassIsNullNotEmpty() {
    assumeTrue(tshark(), "tshark not installed");
    assertThat(new CredentialResolverService().resolve(new File("src/test/resources/fixtures/no-such-file.pcap")))
        .as("so re-analysis keeps what it had").isNull();
  }
}
