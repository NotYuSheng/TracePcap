package com.tracepcap.monitor.service;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

/**
 * A plain ustar archive, written as it streams (#482): each entry's header, then its bytes padded
 * to 512. Chosen over zip so the browser can take each capture straight out of the file by offset,
 * without unpacking it, and so analysts can open it with {@code tar -xf}.
 */
final class TarWriter {

  private static final int BLOCK = 512;
  private final OutputStream out;

  TarWriter(OutputStream out) {
    this.out = out;
  }

  void add(String name, byte[] data) throws IOException {
    header(name, data.length);
    out.write(data);
    pad(data.length);
  }

  /**
   * Streams {@code size} bytes from {@code in}. A stream that ends early is padded with zeros, and
   * one that runs long is cut, so the archive stays readable whatever storage returns; whether it
   * matched is the return value.
   */
  boolean add(String name, long size, InputStream in) throws IOException {
    header(name, size);
    byte[] buf = new byte[64 * 1024];
    long left = size;
    int n;
    while (left > 0 && (n = in.read(buf, 0, (int) Math.min(buf.length, left))) > 0) {
      out.write(buf, 0, n);
      left -= n;
    }
    boolean exact = left == 0 && in.read() == -1;
    while (left > 0) {
      int z = (int) Math.min(buf.length, left);
      out.write(new byte[z]);
      left -= z;
    }
    pad(size);
    return exact;
  }

  void finish() throws IOException {
    out.write(new byte[BLOCK * 2]);
    out.flush();
  }

  private void pad(long size) throws IOException {
    int rem = (int) (size % BLOCK);
    if (rem != 0) out.write(new byte[BLOCK - rem]);
  }

  private void header(String name, long size) throws IOException {
    byte[] h = new byte[BLOCK];
    byte[] n = name.getBytes(StandardCharsets.UTF_8);
    if (n.length > 100) throw new IllegalArgumentException("Tar entry name too long: " + name);
    System.arraycopy(n, 0, h, 0, n.length);
    octal(h, 100, 8, 0644);
    octal(h, 108, 8, 0);
    octal(h, 116, 8, 0);
    octal(h, 124, 12, size);
    octal(h, 136, 12, System.currentTimeMillis() / 1000);
    for (int i = 148; i < 156; i++) h[i] = ' ';
    h[156] = '0';
    byte[] magic = "ustar\u000000".getBytes(StandardCharsets.US_ASCII);
    System.arraycopy(magic, 0, h, 257, magic.length);
    long sum = 0;
    for (byte b : h) sum += b & 0xff;
    octal(h, 148, 7, sum);
    h[155] = ' ';
    out.write(h);
  }

  /** {@code len - 1} octal digits, then a NUL. */
  private static void octal(byte[] h, int at, int len, long v) {
    String s = Long.toOctalString(v);
    if (s.length() > len - 1) throw new IllegalArgumentException("Value too large for a tar header: " + v);
    s = "0".repeat(len - 1 - s.length()) + s;
    byte[] b = s.getBytes(StandardCharsets.US_ASCII);
    System.arraycopy(b, 0, h, at, b.length);
    h[at + len - 1] = 0;
  }
}
