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

  private static final int IDB = 1;
  private static final int PB = 2; // obsolete Packet Block: 16-bit interface id
  private static final int SPB = 3; // Simple Packet Block: always interface 0
  private static final int EPB = 6;
  private static final int BYTE_ORDER_MAGIC = 0x1A2B3C4D;
  /** A larger block means a corrupt length, not a packet: real ones are a snaplen plus headers. */
  private static final int MAX_BLOCK = 16 * 1024 * 1024;

  /** What one part holds: interfaces of one link type, in one byte order (libpcap wants both). */
  record Key(int linkType, boolean bigEndian) {}

  /** One interface description: its part, and its snapshot length. */
  record Iface(Key key, long snaplen) {}

  /**
   * The capture as Suricata can read it: itself, or one pcapng per link type when libpcap would
   * refuse it whole. libpcap reads a pcapng only when every interface has the first one's link type
   * and snapshot length and every section its byte order; otherwise it decodes nothing.
   */
  static Parts readableParts(File capture) {
    Path dir = null;
    try {
      if (!isPcapng(capture)) return Parts.whole(capture);
      List<Iface> ifaces = interfaces(capture);
      if (readableWhole(ifaces)) return Parts.whole(capture);
      Path tmp = Path.of(System.getProperty("java.io.tmpdir"));
      if (Files.getFileStore(tmp).getUsableSpace() < capture.length() * 2) {
        log.warn("Not enough room in {} to split {} for Suricata; it reads it whole and may decode nothing",
            tmp, capture.getName());
        return Parts.whole(capture);
      }
      dir = Files.createTempDirectory("suricata-parts-");
      Map<Key, Long> written = split(capture, dir, maxSnaplens(ifaces));
      if (written.isEmpty()) {
        deleteQuietly(dir);
        return Parts.whole(capture);
      }
      log.info("{} has interfaces libpcap can't read together: Suricata reads each kind separately"
          + " (packets {})", capture.getName(), written);
      List<File> files = new ArrayList<>();
      for (Key k : written.keySet()) files.add(part(dir, k).toFile());
      return new Parts(files, dir);
    } catch (Exception e) {
      deleteQuietly(dir);
      log.warn("Couldn't split {} for Suricata; it reads it whole and may decode nothing: {}",
          capture.getName(), e.toString());
      return Parts.whole(capture);
    }
  }

  /** Whether libpcap reads these interfaces as one file: one link type, snapshot length and order. */
  static boolean readableWhole(List<Iface> ifaces) {
    return ifaces.stream().map(Iface::key).distinct().count() <= 1
        && ifaces.stream().map(Iface::snaplen).distinct().count() <= 1;
  }

  private static Map<Key, Long> maxSnaplens(List<Iface> ifaces) {
    Map<Key, Long> max = new HashMap<>();
    for (Iface i : ifaces) max.merge(i.key(), i.snaplen(), Math::max);
    return max;
  }

  static boolean isPcapng(File f) throws IOException {
    try (InputStream in = Files.newInputStream(f.toPath())) {
      return Arrays.equals(in.readNBytes(4), new byte[] {0x0A, 0x0D, 0x0D, 0x0A});
    }
  }

  /** The link types of the file's interfaces, in order of first appearance. */
  static Set<Integer> linkTypes(File f) throws IOException {
    Set<Integer> types = new LinkedHashSet<>();
    for (Iface i : interfaces(f)) types.add(i.key().linkType());
    return types;
  }

  /** The file's interface descriptions, reading block headers and skipping packet data. */
  static List<Iface> interfaces(File f) throws IOException {
    List<Iface> out = new ArrayList<>();
    try (DataInputStream in = open(f)) {
      ByteOrder order = ByteOrder.LITTLE_ENDIAN;
      while (true) {
        byte[] head = readOrEnd(in, 8);
        if (head == null) break;
        if (isShb(head)) {
          byte[] bom = in.readNBytes(4);
          if (bom.length < 4) break;
          order = orderOf(bom);
          in.skipNBytes(length(head, order) - 12L);
          continue;
        }
        int len = length(head, order);
        if (ByteBuffer.wrap(head).order(order).getInt(0) == IDB) {
          byte[] body = in.readNBytes(len - 8);
          if (body.length < 8) break;
          ByteBuffer b = ByteBuffer.wrap(body).order(order);
          out.add(new Iface(new Key(Short.toUnsignedInt(b.getShort(0)), order == ByteOrder.BIG_ENDIAN),
              Integer.toUnsignedLong(b.getInt(4))));
        } else {
          in.skipNBytes(len - 8L);
        }
      }
    } catch (EOFException cutShort) {
      // A capture cut short: the interfaces seen so far are its interfaces.
    }
    return out;
  }

  /**
   * Writes one pcapng per {@link Key} into {@code dir}, every interface given its part's largest
   * snapshot length ({@code snaplens}); returns key → packets written. Blocks other than sections,
   * interfaces and packets are dropped.
   */
  static Map<Key, Long> split(File capture, Path dir, Map<Key, Long> snaplens) throws IOException {
    Map<Key, Writer> writers = new LinkedHashMap<>();
    try (DataInputStream in = open(capture)) {
      ByteOrder order = ByteOrder.LITTLE_ENDIAN;
      byte[] shb = null;
      List<Key> sectionKeys = new ArrayList<>(); // interface id → its part, per section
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
          sectionKeys.clear();
          for (Writer w : writers.values()) w.newSection(shb);
          continue;
        }
        int type = ByteBuffer.wrap(head).order(order).getInt(0);
        int len = length(head, order);
        byte[] body = in.readNBytes(len - 8);
        if (body.length < len - 8) break; // cut short mid-block: keep what came before
        ByteBuffer b = ByteBuffer.wrap(body).order(order);
        if (shb == null) throw new IOException("no section header before the first block");
        switch (type) {
          case IDB -> {
            Key key = new Key(Short.toUnsignedInt(b.getShort(0)), order == ByteOrder.BIG_ENDIAN);
            int id = sectionKeys.size();
            sectionKeys.add(key);
            Long snaplen = snaplens.get(key);
            if (snaplen != null) b.putInt(4, (int) (long) snaplen);
            final byte[] section = shb;
            Writer w = writers.computeIfAbsent(key, k -> new Writer(part(dir, k), section));
            w.addInterface(id);
            w.write(head, body);
          }
          case EPB, PB -> {
            int id = type == EPB ? b.getInt(0) : Short.toUnsignedInt(b.getShort(0));
            Writer w = id >= 0 && id < sectionKeys.size() ? writers.get(sectionKeys.get(id)) : null;
            if (w == null || !w.has(id)) continue;
            if (type == EPB) b.putInt(0, w.renumbered(id));
            else b.putShort(0, (short) w.renumbered(id));
            w.writePacket(head, body);
          }
          case SPB -> {
            Writer w = sectionKeys.isEmpty() ? null : writers.get(sectionKeys.get(0));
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
    Map<Key, Long> written = new LinkedHashMap<>();
    writers.forEach((k, w) -> {
      if (w.packets > 0) written.put(k, w.packets);
      else deleteQuietly(w.path);
    });
    return written;
  }

  static Path part(Path dir, Key key) {
    return dir.resolve("part-" + key.linkType() + (key.bigEndian() ? "-be" : "") + ".pcapng");
  }

  /**
   * One part's output: the file, and its interfaces renumbered from 0 in each section. A section
   * header is written only before that section's first interface for this part, so a part never
   * holds a section in another byte order.
   */
  private static final class Writer {
    final Path path;
    final OutputStream out;
    final Map<Integer, Integer> ids = new HashMap<>(); // this section's id → id in this file
    byte[] pendingSection;
    long packets;

    Writer(Path path, byte[] shb) {
      this.path = path;
      this.pendingSection = shb;
      try {
        this.out = new BufferedOutputStream(Files.newOutputStream(path));
      } catch (IOException e) {
        throw new java.io.UncheckedIOException(e);
      }
    }

    void newSection(byte[] shb) {
      pendingSection = shb;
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
      if (pendingSection != null) {
        out.write(pendingSection);
        pendingSection = null;
      }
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
