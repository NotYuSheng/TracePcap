package com.tracepcap.conversation.anonymise;

import java.security.GeneralSecurityException;
import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

/**
 * Prefix-preserving address anonymisation, Crypto-PAn (Xu, Fan, Ammar and Moon, 2002), for IPv4 and
 * IPv6 (#1485). Two addresses that share their first n bits share the first n bits of their
 * replacements, so subnets and who-talked-to-whom survive while the addresses themselves don't.
 * The same key gives the same mapping, so a capture can be anonymised again the same way.
 *
 * <p>Bit i of the output is bit i of the input XOR the first bit of AES(key, the input's first i
 * bits followed by the pad's remaining bits). The 32-byte key is the AES key and the pad's seed, as
 * in the reference implementation. Not thread-safe: one per export.
 */
final class CryptoPan {

  private final Cipher aes;
  private final byte[] pad;

  CryptoPan(byte[] key32) {
    if (key32 == null || key32.length != 32) throw new IllegalArgumentException("Crypto-PAn needs a 32-byte key");
    try {
      aes = Cipher.getInstance("AES/ECB/NoPadding");
      aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key32, 0, 16, "AES"));
      byte[] seed = new byte[16];
      System.arraycopy(key32, 16, seed, 0, 16);
      pad = aes.doFinal(seed);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("AES is unavailable", e);
    }
  }

  /** The anonymised address: 4 bytes in, 4 out; 16 in, 16 out. */
  byte[] anonymise(byte[] address) {
    int bits = address.length * 8;
    if (address.length != 4 && address.length != 16) throw new IllegalArgumentException("not an address");
    byte[] out = new byte[address.length];
    byte[] block = new byte[16];
    try {
      for (int i = 0; i < bits; i++) {
        // The block: the address's first i bits, then the pad's.
        System.arraycopy(pad, 0, block, 0, 16);
        int whole = i / 8;
        System.arraycopy(address, 0, block, 0, whole);
        int rest = i % 8;
        if (rest > 0) {
          int mask = 0xFF << (8 - rest) & 0xFF;
          block[whole] = (byte) ((address[whole] & mask) | (pad[whole] & ~mask & 0xFF));
        }
        int flip = (aes.doFinal(block)[0] >>> 7) & 1;
        int bit = (address[i / 8] >>> (7 - i % 8)) & 1;
        if ((bit ^ flip) == 1) out[i / 8] |= (byte) (0x80 >>> (i % 8));
      }
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("AES failed", e);
    }
    return out;
  }
}
