package com.tracepcap.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.tracepcap.analysis.service.HashResolverService.Hash;
import java.io.File;
import java.util.List;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.junit.jupiter.api.Test;

/** NTLM hashes rebuilt from the challenge and the response, as hashcat lines (#1528). */
class HashResolverServiceTest {

  private static boolean tshark() {
    try {
      return new ProcessBuilder("tshark", "--version").start().waitFor() == 0;
    } catch (Exception e) {
      return false;
    }
  }

  @Test
  void buildsNetNtlmV2AndV1FromTheFixture() {
    assumeTrue(tshark(), "tshark not installed");
    List<Hash> all = new HashResolverService().resolve(new File("src/test/resources/fixtures/ntlm-hashes.pcap"));
    var byUser = all.stream().collect(Collectors.toMap(Hash::username, Function.identity()));
    assertThat(byUser).containsOnlyKeys("alice", "bob");

    Hash alice = byUser.get("alice");
    assertThat(alice.hashType()).isEqualTo(HashResolverService.NETNTLMV2);
    assertThat(alice.hashcatMode()).isEqualTo(5600);
    assertThat(alice.salted()).isTrue();
    assertThat(alice.domain()).isEqualTo("CORP");
    assertThat(alice.serverIp()).isEqualTo("10.0.0.80");
    assertThat(alice.hashcat()).isEqualTo(
        "alice::CORP:1122334455667788:aabbccddeeff00112233445566778899:"
            + "010100000000000000112233aabbccdd0000000002000c0043004f005200500000000000");

    Hash bob = byUser.get("bob");
    assertThat(bob.hashType()).isEqualTo(HashResolverService.NETNTLMV1);
    assertThat(bob.hashcatMode()).isEqualTo(5500);
    assertThat(bob.hashcat()).isEqualTo(
        "bob::CORP:1122334455667788990011223344556677889900aabbccdd:"
            + "1122334455667788990011223344556677889900aabbccdd:8877665544332211");
    assertThat(all).allSatisfy(h -> {
      assertThat(h.protocol()).isEqualTo("NTLM");
      assertThat(h.firstFrame()).isPositive();
      assertThat(h.count()).isEqualTo(1);
    });
  }

  /** A row shaped like the pass's output: the given fields set, the rest blank. */
  private static String[] row(int stream, String src, String dst, String type, Object... iv) {
    String[] f = new String[HashResolverService.FIELDS.length];
    java.util.Arrays.fill(f, "");
    f[0] = "1";
    f[1] = "1730000000.5";
    f[2] = Integer.toString(stream);
    f[3] = src;
    f[4] = "40000";
    f[5] = dst;
    f[6] = "445";
    f[7] = type;
    for (int i = 0; i < iv.length; i += 2) f[(int) iv[i]] = (String) iv[i + 1];
    return f;
  }

  @Test
  void anAuthWithNoChallengeOnItsStreamIsSkipped() {
    var state = new HashResolverService.State();
    // AUTHENTICATE with no preceding CHALLENGE on the stream: nothing to salt it with.
    state.accept(row(1, "10.0.0.5", "10.0.0.80", "0x00000003", 9, "eve", 10, "CORP",
        11, "aabbccddeeff00112233445566778899" + "0101ffffffffffff"));
    assertThat(state.finish()).isEmpty();
  }

  @Test
  void aChallengeThenAuthOnAnotherStreamDoNotPair() {
    var state = new HashResolverService.State();
    state.accept(row(1, "10.0.0.80", "10.0.0.5", "0x00000002", 8, "1122334455667788"));
    state.accept(row(2, "10.0.0.5", "10.0.0.80", "0x00000003", 9, "mallory", 10, "CORP",
        11, "aabbccddeeff00112233445566778899" + "0101ffffffffffff"));
    assertThat(state.finish()).as("the auth is on stream 2, the challenge on stream 1").isEmpty();
  }

  @Test
  void theRawSweepFindsNtlmInAProtocolTsharkDoesntDissect() {
    assumeTrue(tshark(), "tshark not installed");
    var svc = new HashResolverService();
    // NTLM over TCP 9999: tshark's ntlmssp dissector sees nothing, so only the sweep finds it.
    List<Hash> all = svc.resolve(new File("src/test/resources/fixtures/ntlm-unknown-proto.pcap"));
    assertThat(all).singleElement().satisfies(h -> {
      assertThat(h.username()).isEqualTo("carol");
      assertThat(h.hashType()).isEqualTo(HashResolverService.NETNTLMV2);
      assertThat(h.serverIp()).isEqualTo("10.0.0.99");
      assertThat(h.hashcat()).startsWith("carol::CORP:1122334455667788:");
    });
  }

  @Test
  void detectionDoesNotDependOnTheMessageTypeString() {
    var state = new HashResolverService.State();
    // Rows whose message-type column is the decimal "3" / "2" some tshark builds print: detection
    // is by the field present (challenge vs response), so it still pairs.
    state.accept(row(1, "10.0.0.80", "10.0.0.5", "2", 8, "1122334455667788"));
    state.accept(row(1, "10.0.0.5", "10.0.0.80", "3", 9, "sam", 10, "CORP",
        11, "aabbccddeeff00112233445566778899" + "0101ffffffffffff"));
    assertThat(state.finish()).singleElement().extracting(Hash::username).isEqualTo("sam");
  }

  @Test
  void aResponseThatIsntV1OrAValidV2BlobIsSkipped() {
    var state = new HashResolverService.State();
    // Longer than a v1 response but with no 0x0101 client-challenge header: not a real NTLMv2 one.
    state.accept(row(1, "10.0.0.80", "10.0.0.5", "2", 8, "1122334455667788"));
    state.accept(row(1, "10.0.0.5", "10.0.0.80", "3", 9, "u", 10, "D",
        11, "aabbccddeeff00112233445566778899" + "deadbeefdeadbeefdeadbeef"));
    // An odd-length response: truncated.
    state.accept(row(2, "10.0.0.80", "10.0.0.5", "2", 8, "2222334455667788"));
    state.accept(row(2, "10.0.0.5", "10.0.0.80", "3", 9, "v", 10, "D", 11, "aabbccddee0"));
    assertThat(state.finish()).isEmpty();
  }

  @Test
  void theSameHashSeenTwiceCountsOnce() {
    var state = new HashResolverService.State();
    for (int k = 0; k < 2; k++) {
      state.accept(row(k, "10.0.0.80", "10.0.0.5", "0x00000002", 8, "1122334455667788"));
      state.accept(row(k, "10.0.0.5", "10.0.0.80", "0x00000003", 9, "sam", 10, "CORP",
          11, "aabbccddeeff00112233445566778899" + "0101ffffffffffff"));
    }
    List<Hash> out = state.finish();
    assertThat(out).hasSize(1);
    assertThat(out.get(0).count()).isEqualTo(2);
  }
}
