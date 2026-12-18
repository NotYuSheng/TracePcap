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

  /** A minimal NTLM CHALLENGE message as a hex string (for a sweep payload). */
  private static String challengeHex(String serverChallenge) {
    byte[] b = new byte[32];
    System.arraycopy(NtlmMessage.SIGNATURE, 0, b, 0, 8);
    b[8] = 2;
    byte[] c = bytes(serverChallenge);
    System.arraycopy(c, 0, b, 24, 8);
    return hex(b);
  }

  /** A minimal NTLM AUTHENTICATE message as a hex string. */
  private static String authHex(String domain, String user, String ntResponse) {
    byte[] dom = domain.getBytes(java.nio.charset.StandardCharsets.UTF_16LE);
    byte[] usr = user.getBytes(java.nio.charset.StandardCharsets.UTF_16LE);
    byte[] nt = bytes(ntResponse);
    int h = 64, ntOff = h, domOff = ntOff + nt.length, usrOff = domOff + dom.length;
    byte[] b = new byte[usrOff + usr.length];
    System.arraycopy(NtlmMessage.SIGNATURE, 0, b, 0, 8);
    b[8] = 3;
    buf(b, 20, nt.length, ntOff);
    buf(b, 28, dom.length, domOff);
    buf(b, 36, usr.length, usrOff);
    System.arraycopy(nt, 0, b, ntOff, nt.length);
    System.arraycopy(dom, 0, b, domOff, dom.length);
    System.arraycopy(usr, 0, b, usrOff, usr.length);
    return hex(b);
  }

  private static void buf(byte[] b, int field, int len, int off) {
    b[field] = (byte) len; b[field + 1] = (byte) (len >> 8);
    b[field + 4] = (byte) off; b[field + 5] = (byte) (off >> 8);
  }

  private static byte[] bytes(String h) {
    byte[] b = new byte[h.length() / 2];
    for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(h.substring(i * 2, i * 2 + 2), 16);
    return b;
  }

  private static String hex(byte[] b) {
    StringBuilder sb = new StringBuilder();
    for (byte x : b) sb.append(String.format("%02x", x));
    return sb.toString();
  }

  /** A sweep row (SWEEP_FIELDS layout): frame, time, stream, src, sport, dst, dport, payload. */
  private static String[] sweepRow(int stream, String src, String dst, String payloadHex) {
    return new String[] {"1", "1730000000.5", Integer.toString(stream), src, "40000", dst, "445", payloadHex};
  }

  @Test
  void aStreamTheDissectorSawButCouldntPairFallsThroughToTheSweep() {
    var state = new HashResolverService.State();
    // The dissector sees only the CHALLENGE on stream 5 (no AUTHENTICATE paired): no hash, so the
    // stream is not claimed by the dissector.
    state.accept(row(5, "10.0.0.80", "10.0.0.5", "0x00000002", 8, "1122334455667788"));
    // The sweep has the whole exchange on stream 5 and must complete it.
    state.acceptSweep(sweepRow(5, "10.0.0.80", "10.0.0.5", challengeHex("1122334455667788")));
    state.acceptSweep(sweepRow(5, "10.0.0.5", "10.0.0.80",
        authHex("CORP", "late", "aabbccddeeff00112233445566778899" + "0101ffffffffffff")));
    assertThat(state.finish()).singleElement().extracting(Hash::username).isEqualTo("late");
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
