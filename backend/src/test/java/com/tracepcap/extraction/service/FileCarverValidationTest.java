package com.tracepcap.extraction.service;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/** The carver's structural checks for weak-magic types, so DNS/DHCP bytes aren't carved as images (#1537). */
class FileCarverValidationTest {

  private static byte[] concat(int... bytes) {
    byte[] b = new byte[bytes.length];
    for (int i = 0; i < bytes.length; i++) b[i] = (byte) bytes[i];
    return b;
  }

  @Test
  void aRealIcoHeaderPassesAndProtocolBytesDont() {
    // reserved 0, type 1, count 1; one directory entry whose 8-byte image sits at offset 22.
    byte[] ico = new byte[30];
    byte[] head = concat(0x00, 0x00, 0x01, 0x00, 0x01, 0x00, // header + count
        16, 16, 0, 0, 0x01, 0x00, 0x20, 0x00, // entry: w,h,colors,reserved,planes,bpp
        0x08, 0x00, 0x00, 0x00, 0x16, 0x00, 0x00, 0x00); // size=8, offset=22
    System.arraycopy(head, 0, ico, 0, head.length);
    assertThat(FileExtractionService.looksLikeIco(ico, 0)).isTrue();

    // A DNS response header that happens to start 00 00 01 00 (id 0, flags, qdcount 1 ...).
    byte[] dns = concat(0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 'w', 'w', 'w');
    assertThat(FileExtractionService.looksLikeIco(dns, 0)).isFalse();
  }

  @Test
  void aRealPcxHeaderPassesAndProtocolBytesDont() {
    byte[] pcx = new byte[128];
    byte[] head = concat(0x0A, 0x05, 0x01, 0x08, 0, 0, 0, 0, 99, 0, 99, 0); // v5, RLE, 8bpp, 0..99
    System.arraycopy(head, 0, pcx, 0, head.length);
    assertThat(FileExtractionService.looksLikePcx(pcx, 0)).isTrue();

    // A DHCP xid or other bytes starting 0x0A with an implausible version/encoding.
    byte[] junk = concat(0x0A, 0x00, 0xA0, 0xFF, 0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0);
    assertThat(FileExtractionService.looksLikePcx(junk, 0)).isFalse();
    // 0x0A followed by a bad bit depth.
    byte[] badBpp = concat(0x0A, 0x05, 0x01, 0x07, 0, 0, 0, 0, 10, 0, 10, 0);
    assertThat(FileExtractionService.looksLikePcx(badBpp, 0)).isFalse();
  }

  @Test
  void unlistedTypesAreUnaffected() {
    assertThat(FileExtractionService.structurallyPlausible("application/pdf", new byte[] {0x25, 0x50}, 0)).isTrue();
    assertThat(FileExtractionService.structurallyPlausible("application/zip", new byte[0], 0)).isTrue();
  }
}
