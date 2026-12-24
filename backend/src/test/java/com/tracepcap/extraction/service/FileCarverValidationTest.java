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

  /** A full 128-byte PCX header: v5, RLE, 8bpp, window 0..99, reserved byte 0, 1 plane. */
  private static byte[] pcxHeader() {
    byte[] pcx = new byte[128];
    byte[] head = concat(0x0A, 0x05, 0x01, 0x08, 0, 0, 0, 0, 99, 0, 99, 0);
    System.arraycopy(head, 0, pcx, 0, head.length);
    pcx[65] = 1; // nPlanes (byte 64 reserved stays 0)
    return pcx;
  }

  @Test
  void aRealPcxHeaderPassesAndProtocolBytesDont() {
    assertThat(FileExtractionService.looksLikePcx(pcxHeader(), 0)).isTrue();

    // Starts 0x0A but is shorter than a PCX header: can't be one.
    byte[] shortish = concat(0x0A, 0x05, 0x01, 0x08, 0, 0, 0, 0, 99, 0, 99, 0);
    assertThat(FileExtractionService.looksLikePcx(shortish, 0)).isFalse();

    // Plausible head but a non-zero reserved byte (byte 64) — real protocol bytes rarely leave it 0.
    byte[] badReserved = pcxHeader();
    badReserved[64] = 0x42;
    assertThat(FileExtractionService.looksLikePcx(badReserved, 0)).isFalse();

    // Plausible head but an implausible plane count.
    byte[] badPlanes = pcxHeader();
    badPlanes[65] = 7;
    assertThat(FileExtractionService.looksLikePcx(badPlanes, 0)).isFalse();

    // A version the carver doesn't register (v4), and a bad bit depth, are rejected.
    byte[] badVersion = pcxHeader();
    badVersion[1] = 4;
    assertThat(FileExtractionService.looksLikePcx(badVersion, 0)).isFalse();
    byte[] badBpp = pcxHeader();
    badBpp[3] = 7;
    assertThat(FileExtractionService.looksLikePcx(badBpp, 0)).isFalse();
  }

  @Test
  void unlistedTypesAreUnaffected() {
    assertThat(FileExtractionService.structurallyPlausible("application/pdf", new byte[] {0x25, 0x50}, 0)).isTrue();
    assertThat(FileExtractionService.structurallyPlausible("application/zip", new byte[0], 0)).isTrue();
  }
}
