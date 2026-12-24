package com.tracepcap.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Base64;
import java.util.List;
import org.junit.jupiter.api.Test;

/** Parsing NTLMSSP straight from bytes, for carriers tshark doesn't dissect (#1543). */
class NtlmMessageTest {

  /** A minimal NTLM CHALLENGE (type 2): signature, type, target-name buffer, flags, the challenge. */
  private static byte[] challenge(String challengeHex) {
    byte[] b = new byte[32];
    System.arraycopy(NtlmMessage.SIGNATURE, 0, b, 0, 8);
    b[8] = 2; // message type 2, little-endian
    byte[] c = hexToBytes(challengeHex);
    System.arraycopy(c, 0, b, 24, 8);
    return b;
  }

  /** A minimal NTLM AUTHENTICATE (type 3): header with the NT / domain / user security buffers, then the payload. */
  private static byte[] authenticate(String domain, String user, byte[] ntResponse) {
    byte[] dom = domain.getBytes(java.nio.charset.StandardCharsets.UTF_16LE);
    byte[] usr = user.getBytes(java.nio.charset.StandardCharsets.UTF_16LE);
    int header = 64;
    int ntOff = header, domOff = ntOff + ntResponse.length, usrOff = domOff + dom.length;
    byte[] b = new byte[usrOff + usr.length];
    System.arraycopy(NtlmMessage.SIGNATURE, 0, b, 0, 8);
    b[8] = 3; // message type 3
    buffer(b, 20, ntResponse.length, ntOff); // NtChallengeResponse
    buffer(b, 28, dom.length, domOff); // DomainName
    buffer(b, 36, usr.length, usrOff); // UserName
    System.arraycopy(ntResponse, 0, b, ntOff, ntResponse.length);
    System.arraycopy(dom, 0, b, domOff, dom.length);
    System.arraycopy(usr, 0, b, usrOff, usr.length);
    return b;
  }

  private static void buffer(byte[] b, int field, int len, int off) {
    b[field] = (byte) len;
    b[field + 1] = (byte) (len >> 8);
    b[field + 2] = (byte) len; // maxlen
    b[field + 3] = (byte) (len >> 8);
    b[field + 4] = (byte) off;
    b[field + 5] = (byte) (off >> 8);
  }

  private static byte[] hexToBytes(String h) {
    byte[] b = new byte[h.length() / 2];
    for (int i = 0; i < b.length; i++) b[i] = (byte) Integer.parseInt(h.substring(i * 2, i * 2 + 2), 16);
    return b;
  }

  @Test
  void readsAChallengeAndAnAuthenticateFromRawBytesAtAnyOffset() {
    byte[] framed = new byte[10 + 32];
    byte[] chal = challenge("1122334455667788");
    System.arraycopy("CHALLENGE ".getBytes(), 0, framed, 0, 10);
    System.arraycopy(chal, 0, framed, 10, chal.length);
    List<NtlmMessage> c = NtlmMessage.findAll(framed);
    assertThat(c).singleElement().satisfies(m -> {
      assertThat(m.type()).isEqualTo(NtlmMessage.TYPE_CHALLENGE);
      assertThat(m.serverChallenge()).isEqualTo("1122334455667788");
    });

    byte[] nt = hexToBytes("aabbccddeeff00112233445566778899" + "0101ffffffffffff");
    List<NtlmMessage> a = NtlmMessage.findAll(authenticate("CORP", "carol", nt));
    assertThat(a).singleElement().satisfies(m -> {
      assertThat(m.type()).isEqualTo(NtlmMessage.TYPE_AUTHENTICATE);
      assertThat(m.user()).isEqualTo("carol");
      assertThat(m.domain()).isEqualTo("CORP");
      assertThat(m.ntResponse()).isEqualTo("aabbccddeeff00112233445566778899" + "0101ffffffffffff");
    });
  }

  @Test
  void readsNtlmBase64EncodedInATextProtocol() {
    String token = Base64.getEncoder().encodeToString(challenge("8877665544332211"));
    byte[] line = ("NTLM " + token + "\r\n").getBytes();
    assertThat(NtlmMessage.findAll(line)).singleElement()
        .extracting(NtlmMessage::serverChallenge).isEqualTo("8877665544332211");
  }

  @Test
  void aBufferOffsetNearIntegerMaxDoesNotOverflowTheBoundsCheck() {
    byte[] b = new byte[64];
    System.arraycopy(NtlmMessage.SIGNATURE, 0, b, 0, 8);
    b[8] = 3;
    // NT response: len 16, offset 0x7FFFFFF0 — off + len would overflow to negative.
    b[20] = 16;
    b[24] = (byte) 0xF0; b[25] = (byte) 0xFF; b[26] = (byte) 0xFF; b[27] = (byte) 0x7F;
    assertThat(NtlmMessage.findAll(b)).isEmpty(); // no ArrayIndexOutOfBounds
  }

  @Test
  void aTruncatedOrNonNtlmBufferIsIgnored() {
    // The signature, type 3, but offsets pointing past the end: no crash, nothing returned.
    byte[] b = new byte[44];
    System.arraycopy(NtlmMessage.SIGNATURE, 0, b, 0, 8);
    b[8] = 3;
    buffer(b, 20, 999, 9000); // NT response far past the end
    assertThat(NtlmMessage.findAll(b)).isEmpty();
    assertThat(NtlmMessage.findAll("nothing to see".getBytes())).isEmpty();
  }
}
