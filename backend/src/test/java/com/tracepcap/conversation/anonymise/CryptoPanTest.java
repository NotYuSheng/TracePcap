package com.tracepcap.conversation.anonymise;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.common.net.Cidr;
import org.junit.jupiter.api.Test;

/** Crypto-PAn against the reference implementation's published sample (Xu et al.). */
class CryptoPanTest {

  private static final int[] KEY = {
    21, 34, 23, 141, 51, 164, 207, 128, 19, 10, 91, 22, 73, 144, 125, 16,
    216, 152, 143, 131, 121, 121, 101, 39, 98, 87, 76, 45, 42, 132, 34, 2
  };

  private static final String[][] SAMPLE = {
    {"128.11.68.132", "135.242.180.132"},
    {"129.118.74.4", "134.136.186.123"},
    {"130.132.252.244", "133.68.164.234"},
    {"141.223.7.43", "141.167.8.160"},
    {"141.233.145.108", "141.129.237.235"},
    {"152.163.225.39", "151.140.114.167"},
    {"156.29.3.236", "147.225.12.42"},
    {"165.247.96.84", "162.9.99.234"},
    {"166.107.77.190", "160.132.178.185"},
    {"192.102.249.13", "252.138.62.131"},
    {"192.215.32.125", "252.43.47.189"},
    {"192.233.80.103", "252.25.108.8"},
    {"192.41.57.43", "252.222.221.184"},
  };

  @Test
  void matchesTheReferenceSample() {
    byte[] key = new byte[32];
    for (int i = 0; i < 32; i++) key[i] = (byte) KEY[i];
    CryptoPan pan = new CryptoPan(key);
    for (String[] pair : SAMPLE) {
      assertThat(Cidr.formatAddress(pan.anonymise(Cidr.addressBytes(pair[0])))).as(pair[0]).isEqualTo(pair[1]);
    }
  }

  @Test
  void ipv6KeepsSharedPrefixes() {
    CryptoPan pan = new CryptoPan(new byte[32]);
    String a = Cidr.formatAddress(pan.anonymise(Cidr.addressBytes("2001:db8:1:2::10")));
    String b = Cidr.formatAddress(pan.anonymise(Cidr.addressBytes("2001:db8:1:2::20")));
    byte[] x = Cidr.addressBytes(a), y = Cidr.addressBytes(b);
    for (int i = 0; i < 15; i++) assertThat(x[i]).as("byte " + i).isEqualTo(y[i]);
    assertThat(a).isNotEqualTo(b);
  }
}
