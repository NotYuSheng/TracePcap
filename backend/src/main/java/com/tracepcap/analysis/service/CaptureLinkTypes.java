package com.tracepcap.analysis.service;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import lombok.extern.slf4j.Slf4j;

/**
 * Splits a pcapng that mixes link-layer types into one pcapng per type (#1273).
 *
 * <p>Suricata reads captures through libpcap, which can't read a pcapng whose interfaces have
 * different link types (Ethernet beside Linux cooked, raw IP or loopback, as multi-interface
 * Wireshark captures often are): it decodes 0 packets, and the capture gets no IDS alerts. Each part
 * written here keeps only the interfaces of one link type (renumbered from 0) and their packets, so
 * libpcap reads it; the parts' records still resolve onto the conversations by 5-tuple. A flow seen
 * on two interfaces of different types (a router's ingress and egress) is inspected once per part.
 *
 * <p>The split is one pass over the file's blocks, in Java: no tool to time out, packets keep their
 * interfaces' timestamp resolution, and a capture cut short keeps every packet before the cut. A
 * plain pcap has one link type by definition, and a pcapng whose interfaces agree is used as it is;
 * telling the two apart reads only block headers.
 */
@Slf4j
final class CaptureLinkTypes {

  private CaptureLinkTypes() {}

  /** What Suricata should read; {@link #close} removes the parts written for it, if any. */
  record Parts(List<File> files, Path dir) implements AutoCloseable {
    static Parts whole(File capture) {
      return new Parts(List.of(capture), null);
    }

    @Override
    public void close() {
      deleteQuietly(dir);
    }
  }

  private static final int SHB = 0x0A0D0D0A;
  private static final int IDB = 1;
  private static final int PB = 2; // obsolete Packet Block: 16-bit interface id
  private static final int SPB = 3; // Simple Packet Block: always interface 0
  private static final int EPB = 6;
  private static final int BYTE_ORDER_MAGIC = 0x1A2B3C4D;
  /** No real block is near this; a larger length means a corrupt file, not a packet. */
  private static final int MAX_BLOCK = 256 * 1024 * 1024;

  /** The capture as Suricata can read it: itself, or one pcapng per link type when it mixes them. */
  static Parts readableParts(File capture) {
    Path dir = null;
    try {
      if (!isPcapng(capture)) return Parts.whole(capture);
      Set<Integer> types = linkTypes(capture);
      if (types.size() < 2) return Parts.whole(capture);
      dir = Files.createTempDirectory("suricata-parts-");
      Map<Integer, Long> written = split(capture, dir);
      if (written.isEmpty()) {
        deleteQuietly(dir);
        return Parts.whole(capture);
      }
      log.info("{} mixes link types {}: Suricata reads each separately (packets per type {})",
          capture.getName(), types, written);
      List<File> files = new ArrayList<>();
      for (Integer t : written.keySet()) files.add(part(dir, t).toFile());
      return new Parts(files, dir);
    } catch (Exception e) {
      deleteQuietly(dir);
      log.warn("Couldn't split {} by link type; Suricata reads it whole and may decode nothing: {}",
          capture.getName(), e.toString());
      return Parts.whole(capture);
    }
  }

  static boolean isPcapng(File f) throws IOException {
    try (InputStream in = Files.newInputStream(f.toPath())) {
      return Arrays.equals(in.readNBytes(4), new byte[] {0x0A, 0x0D, 0x0D, 0x0A});
    }
  }

  /** The link types of the file's interfaces, reading block headers and skipping packet data. */
  static Set<Integer> linkTypes(File f) throws IOException {
    Set<Integer> types = new LinkedHashSet<>();
    try (DataInputStream in = open(f)) {
      ByteOrder order = ByteOrder.LITTLE_ENDIAN;
      while (true) {
        byte[] head = readOrEnd(in, 8);
        if (head == null) break;
        int type = ByteBuffer.wrap(head).order(order).getInt(0);
        if (isShb(head)) {
          byte[] bom = in.readNBytes(4);
          if (bom.length < 4) break;
          order = orderOf(bom);
          in.skipNBytes(length(head, order) - 12L);
          continue;
        }
        int len = length(head, order);
        if (type == IDB) {
          byte[] body = in.readNBytes(len - 8);
          if (body.length < 2) break;
          types.add(Short.toUnsignedInt(ByteBuffer.wrap(body).order(order).getShort(0)));
        } else {
          in.skipNBytes(len - 8L);
        }
      }
    } catch (EOFException cutShort) {
      // A capture cut short: the interfaces seen so far are its interfaces.
    }
    return types;
  }

  /**
   * Writes {@code part-<linktype>.pcapng} into {@code dir} for each link type with packets; returns
   * link type → packets written. Blocks other than sections, interfaces and packets are dropped.
   */
  static Map<Integer, Long> split(File capture, Path dir) throws IOException {
    Map<Integer, Writer> writers = new LinkedHashMap<>();
    try (DataInputStream in = open(capture)) {
      ByteOrder order = ByteOrder.LITTLE_ENDIAN;
      byte[] shb = null;
      List<Integer> sectionTypes = new ArrayList<>(); // interface id → link type, per section
      while (true) {
        byte[] head = readOrEnd(in, 8);
        if (head == null) break;
        if (isShb(head)) {
          byte[] bom = in.readNBytes(4);
          if (bom.length < 4) break;
          order = orderOf(bom);
          int len = length(head, order);
          byte[] rest = in.readNBytes(len - 12);
          if (rest.length < len - 12) break;
          shb = concat(head, bom, rest);
          sectionTypes.clear();
          for (Writer w : writers.values()) w.newSection(shb);
          continue;
        }
        ByteBuffer h = ByteBuffer.wrap(head).order(order);
        int type = h.getInt(0);
        int len = length(head, order);
        byte[] body = in.readNBytes(len - 8);
        if (body.length < len - 8) break; // cut short mid-block: keep what came before
        ByteBuffer b = ByteBuffer.wrap(body).order(order);
        if (shb == null) throw new IOException("no section header before the first block");
        switch (type) {
          case IDB -> {
            int linkType = Short.toUnsignedInt(b.getShort(0));
            int id = sectionTypes.size();
            sectionTypes.add(linkType);
            final byte[] section = shb;
            Writer w = writers.computeIfAbsent(linkType, t -> new Writer(part(dir, t), section));
            w.addInterface(id);
            w.write(head, body);
          }
          case EPB, PB -> {
            int id = type == EPB ? b.getInt(0) : Short.toUnsignedInt(b.getShort(0));
            Writer w = id < sectionTypes.size() ? writers.get(sectionTypes.get(id)) : null;
            if (w == null) continue;
            if (type == EPB) b.putInt(0, w.renumbered(id));
            else b.putShort(0, (short) w.renumbered(id));
            w.writePacket(head, body);
          }
          case SPB -> {
            Writer w = sectionTypes.isEmpty() ? null : writers.get(sectionTypes.get(0));
            if (w != null && w.has(0)) w.writePacket(head, body);
          }
          default -> { } // name resolution, statistics, decryption secrets: not needed to inspect
        }
      }
    } catch (EOFException cutShort) {
      // Keep every whole packet before the cut.
    } finally {
      for (Writer w : writers.values()) w.close();
    }
    Map<Integer, Long> written = new LinkedHashMap<>();
    writers.forEach((t, w) -> {
      if (w.packets > 0) written.put(t, w.packets);
      else deleteQuietly(w.path);
    });
    return written;
  }

  static Path part(Path dir, int linkType) {
    return dir.resolve("part-" + linkType + ".pcapng");
  }

  /** One link type's output: the file, and its interfaces renumbered from 0 in each section. */
  private static final class Writer {
    final Path path;
    final OutputStream out;
    final Map<Integer, Integer> ids = new HashMap<>(); // this section's id → id in this file
    long packets;

    Writer(Path path, byte[] shb) {
      this.path = path;
      try {
        this.out = new BufferedOutputStream(Files.newOutputStream(path));
        out.write(shb);
      } catch (IOException e) {
        throw new java.io.UncheckedIOException(e);
      }
    }

    void newSection(byte[] shb) throws IOException {
      out.write(shb);
      ids.clear();
    }

    void addInterface(int id) {
      ids.put(id, ids.size());
    }

    boolean has(int id) {
      return ids.containsKey(id);
    }

    int renumbered(int id) {
      return ids.get(id);
    }

    void write(byte[] head, byte[] body) throws IOException {
      out.write(head);
      out.write(body);
    }

    void writePacket(byte[] head, byte[] body) throws IOException {
      write(head, body);
      packets++;
    }

    void close() {
      try {
        out.close();
      } catch (IOException e) {
        log.debug("Closing {}: {}", path, e.getMessage());
      }
    }
  }

  private static DataInputStream open(File f) throws IOException {
    return new DataInputStream(new BufferedInputStream(Files.newInputStream(f.toPath()), 1 << 16));
  }

  /** {@code n} bytes, or null at a clean end of file. */
  private static byte[] readOrEnd(InputStream in, int n) throws IOException {
    byte[] b = in.readNBytes(n);
    if (b.length == 0) return null;
    if (b.length < n) throw new EOFException();
    return b;
  }

  private static boolean isShb(byte[] head) {
    return head[0] == 0x0A && head[1] == 0x0D && head[2] == 0x0D && head[3] == 0x0A;
  }

  private static ByteOrder orderOf(byte[] bom) throws IOException {
    int le = ByteBuffer.wrap(bom).order(ByteOrder.LITTLE_ENDIAN).getInt();
    if (le == BYTE_ORDER_MAGIC) return ByteOrder.LITTLE_ENDIAN;
    if (Integer.reverseBytes(le) == BYTE_ORDER_MAGIC) return ByteOrder.BIG_ENDIAN;
    throw new IOException("not a pcapng section header");
  }

  /** A block's total length, checked: at least its header and trailer, 4-aligned, bounded. */
  private static int length(byte[] head, ByteOrder order) throws IOException {
    int len = ByteBuffer.wrap(head).order(order).getInt(4);
    // Corrupt from here on: treated as the end, as a capture cut short is.
    if (len < 12 || len % 4 != 0 || len > MAX_BLOCK) throw new EOFException("bad pcapng block length " + len);
    return len;
  }

  private static byte[] concat(byte[]... parts) {
    int n = 0;
    for (byte[] p : parts) n += p.length;
    byte[] out = new byte[n];
    int at = 0;
    for (byte[] p : parts) {
      System.arraycopy(p, 0, out, at, p.length);
      at += p.length;
    }
    return out;
  }

  private static void deleteQuietly(Path p) {
    if (p == null) return;
    try (var walk = Files.walk(p)) {
      walk.sorted(java.util.Comparator.reverseOrder()).forEach(x -> x.toFile().delete());
    } catch (IOException ignored) {
      // best effort: a temp file left behind is cleaned by the OS
    }
  }
}
