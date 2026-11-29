package com.tracepcap.analysis.service;

import com.tracepcap.common.net.ServicePorts;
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
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import lombok.extern.slf4j.Slf4j;

/**
 * Gives Suricata a TCP handshake for every connection the capture joined mid-stream (#1277).
 *
 * <p>Suricata lets protocol detection turn a mid-stream flow round when it thinks it saw the server
 * first (OISF feature #2572). Its DCERPC detection does that even to flows that begin with the
 * client's Bind, so on PCAP-ATTACK's Zerologon capture every connection came out server-first and
 * the {@code flow:to_server} rules for the exploit never fired (0 alerts; 5 with this). A flow with
 * a handshake isn't mid-stream, so nothing turns it round.
 *
 * <p>The handshake goes only into the copy Suricata reads, never into what's stored, just before the
 * flow's first packet: SYN, SYN+ACK and ACK, with the sequence numbers that first packet implies.
 * Which side opened it is Suricata's own first guess, the first packet's sender, unless that packet
 * comes from an infrastructure service port ({@link ServicePorts}) to one that isn't, which is a
 * capture that began with the server's reply. Only flows whose first packet carries an ACK, on the
 * link types whose headers can be copied, get one; the rest are left as they were.
 */
@Slf4j
final class MidstreamHandshakes {

  private MidstreamHandshakes() {}

  /** The capture Suricata should read, and how many packets were added to it. */
  record Primed(File file, long added, Path dir) implements AutoCloseable {
    static Primed asIs(File f) {
      return new Primed(f, 0, null);
    }

    @Override
    public void close() {
      if (dir == null) return;
      try (var walk = Files.walk(dir)) {
        walk.sorted(java.util.Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
      } catch (IOException ignored) {
        // best effort
      }
    }
  }

  private static final int PCAPNG_SHB = 0x0A0D0D0A;
  private static final int IDB = 1, EPB = 6;
  private static final int MAX_RECORD = 16 * 1024 * 1024;

  static Primed prime(File capture) {
    Path dir = null;
    try {
      Format format = Format.of(capture);
      if (format == null) return Primed.asIs(capture);
      Set<FlowKey> opened = new HashSet<>();
      if (!anyToPrime(capture, format, opened)) return Primed.asIs(capture);
      Path tmp = Path.of(System.getProperty("java.io.tmpdir"));
      if (Files.getFileStore(tmp).getUsableSpace() < capture.length() * 2) {
        log.warn("Not enough room in {} to give {} its handshakes; Suricata reads it as it is", tmp,
            capture.getName());
        return Primed.asIs(capture);
      }
      dir = Files.createTempDirectory("suricata-primed-");
      Path out = dir.resolve(capture.getName());
      long added = write(capture, format, opened, out);
      if (added == 0) {
        new Primed(null, 0, dir).close();
        return Primed.asIs(capture);
      }
      log.debug("Gave {} mid-stream TCP connection(s) in {} a handshake for Suricata", added / 3,
          capture.getName());
      return new Primed(out.toFile(), added, dir);
    } catch (Exception e) {
      if (dir != null) new Primed(null, 0, dir).close();
      log.warn("Couldn't add handshakes to {}; Suricata reads it as it is: {}", capture.getName(), e.toString());
      return Primed.asIs(capture);
    }
  }

  // ── Reading packets ─────────────────────────────────────────────────────────

  /** pcap (either byte order, micro- or nanosecond) or pcapng. */
  record Format(boolean pcapng, ByteOrder order, boolean nanos, int linkType) {
    static Format of(File f) throws IOException {
      try (InputStream in = Files.newInputStream(f.toPath())) {
        byte[] h = in.readNBytes(24);
        if (h.length < 4) return null;
        int le = ByteBuffer.wrap(h).order(ByteOrder.LITTLE_ENDIAN).getInt(0);
        if (le == PCAPNG_SHB) return new Format(true, null, false, -1);
        if (h.length < 24) return null;
        for (ByteOrder o : List.of(ByteOrder.LITTLE_ENDIAN, ByteOrder.BIG_ENDIAN)) {
          int magic = ByteBuffer.wrap(h).order(o).getInt(0);
          int link = ByteBuffer.wrap(h).order(o).getInt(20) & 0x0FFFFFFF;
          if (magic == 0xA1B2C3D4) return new Format(false, o, false, link);
          if (magic == 0xA1B23C4D) return new Format(false, o, true, link);
        }
        return null;
      }
    }
  }

  /** One packet as read: where its frame is, its link type, and (for writing) its raw record. */
  private record Packet(byte[] head, byte[] body, int frameAt, int frameLen, int linkType,
      ByteOrder order, int iface) {}

  private interface PacketSink {
    void packet(Packet p) throws IOException;

    /** A non-packet record (file header, section, interface, statistics): passed through. */
    default void other(byte[] head, byte[] body) throws IOException {}
  }

  /** Reads every record, handing packets and other records to {@code sink}; stops at a cut. */
  private static void read(File f, Format fmt, PacketSink sink) throws IOException {
    try (DataInputStream in = new DataInputStream(new BufferedInputStream(Files.newInputStream(f.toPath()), 1 << 16))) {
      if (!fmt.pcapng()) {
        sink.other(in.readNBytes(24), new byte[0]);
        while (true) {
          byte[] head = in.readNBytes(16);
          if (head.length < 16) break;
          int incl = ByteBuffer.wrap(head).order(fmt.order()).getInt(8);
          if (incl < 0 || incl > MAX_RECORD) break;
          byte[] body = in.readNBytes(incl);
          if (body.length < incl) break;
          sink.packet(new Packet(head, body, 0, incl, fmt.linkType(), fmt.order(), 0));
        }
        return;
      }
      ByteOrder order = ByteOrder.LITTLE_ENDIAN;
      List<Integer> links = new ArrayList<>();
      while (true) {
        byte[] head = in.readNBytes(8);
        if (head.length < 8) break;
        if (head[0] == 0x0A && head[1] == 0x0D && head[2] == 0x0D && head[3] == 0x0A) {
          byte[] bom = in.readNBytes(4);
          if (bom.length < 4) break;
          order = ByteBuffer.wrap(bom).order(ByteOrder.LITTLE_ENDIAN).getInt() == 0x1A2B3C4D
              ? ByteOrder.LITTLE_ENDIAN : ByteOrder.BIG_ENDIAN;
          int len = ByteBuffer.wrap(head).order(order).getInt(4);
          if (len < 12 || len > MAX_RECORD) break;
          byte[] rest = in.readNBytes(len - 12);
          if (rest.length < len - 12) break;
          links.clear();
          byte[] body = new byte[4 + rest.length];
          System.arraycopy(bom, 0, body, 0, 4);
          System.arraycopy(rest, 0, body, 4, rest.length);
          sink.other(head, body);
          continue;
        }
        ByteBuffer h = ByteBuffer.wrap(head).order(order);
        int type = h.getInt(0), len = h.getInt(4);
        if (len < 12 || len % 4 != 0 || len > MAX_RECORD) break;
        byte[] body = in.readNBytes(len - 8);
        if (body.length < len - 8) break;
        ByteBuffer b = ByteBuffer.wrap(body).order(order);
        if (type == IDB) links.add(Short.toUnsignedInt(b.getShort(0)));
        if (type == EPB && body.length >= 20) {
          int iface = b.getInt(0);
          int cap = b.getInt(12);
          if (iface >= 0 && iface < links.size() && cap >= 0 && 20 + cap <= body.length) {
            sink.packet(new Packet(head, body, 20, cap, links.get(iface), order, iface));
            continue;
          }
        }
        sink.other(head, body);
      }
    } catch (EOFException cut) {
      // a capture cut short: what came before stands
    }
  }

  // ── Finding the flows ───────────────────────────────────────────────────────

  /** A TCP connection, either way round. */
  record FlowKey(String a, String b) {
    static FlowKey of(Tcp t) {
      String x = t.src() + "|" + t.srcPort(), y = t.dst() + "|" + t.dstPort();
      return x.compareTo(y) <= 0 ? new FlowKey(x, y) : new FlowKey(y, x);
    }
  }

  /** The TCP facts of one packet, and where its link-layer header ends. */
  record Tcp(String src, String dst, byte[] srcAddr, byte[] dstAddr, int srcPort, int dstPort,
      long seq, long ack, int flags, int l2Len, boolean v6) {
    boolean syn() { return (flags & 0x02) != 0; }

    boolean ackFlag() { return (flags & 0x10) != 0; }
  }

  /** Whether any flow lacks a handshake; fills {@code opened} with those that have one. */
  private static boolean anyToPrime(File f, Format fmt, Set<FlowKey> opened) throws IOException {
    Set<FlowKey> seen = new HashSet<>();
    read(f, fmt, p -> {
      Tcp t = tcp(p);
      if (t == null) return;
      FlowKey k = FlowKey.of(t);
      seen.add(k);
      if (t.syn()) opened.add(k);
    });
    return seen.size() > opened.size();
  }

  // ── Writing ─────────────────────────────────────────────────────────────────

  private static long write(File f, Format fmt, Set<FlowKey> opened, Path outPath) throws IOException {
    Set<FlowKey> handled = new HashSet<>(opened);
    long[] added = {0};
    try (OutputStream out = new BufferedOutputStream(Files.newOutputStream(outPath), 1 << 16)) {
      read(f, fmt, new PacketSink() {
        @Override
        public void packet(Packet p) throws IOException {
          Tcp t = tcp(p);
          if (t != null && t.ackFlag() && t.ack() != 0 && handled.add(FlowKey.of(t))) {
            for (byte[][] rec : handshake(p, t, fmt)) {
              out.write(rec[0]);
              out.write(rec[1]);
              added[0]++;
            }
          } else if (t != null) {
            handled.add(FlowKey.of(t));
          }
          out.write(p.head());
          out.write(p.body());
        }

        @Override
        public void other(byte[] head, byte[] body) throws IOException {
          out.write(head);
          out.write(body);
        }
      });
    }
    return added[0];
  }

  /** The three records to put before {@code p}: SYN, SYN+ACK, ACK. */
  private static List<byte[][]> handshake(Packet p, Tcp t, Format fmt) {
    boolean senderIsClient =
        !(ServicePorts.isInfrastructure(t.srcPort()) && !ServicePorts.isInfrastructure(t.dstPort()));
    byte[] cAddr = senderIsClient ? t.srcAddr() : t.dstAddr();
    byte[] sAddr = senderIsClient ? t.dstAddr() : t.srcAddr();
    int cPort = senderIsClient ? t.srcPort() : t.dstPort();
    int sPort = senderIsClient ? t.dstPort() : t.srcPort();
    long cIsn = ((senderIsClient ? t.seq() : t.ack()) - 1) & 0xFFFFFFFFL;
    long sIsn = ((senderIsClient ? t.ack() : t.seq()) - 1) & 0xFFFFFFFFL;
    byte[] l2 = Arrays.copyOfRange(p.body(), p.frameAt(), p.frameAt() + t.l2Len());
    // The link-layer header is the first packet's; frames from the other side swap Ethernet's MACs.
    byte[] l2Reverse = p.linkType() == 1 && l2.length >= 12 ? swapMacs(l2) : l2;
    byte[] l2Client = senderIsClient ? l2 : l2Reverse;
    byte[] l2Server = senderIsClient ? l2Reverse : l2;
    List<byte[][]> out = new ArrayList<>();
    out.add(record(p, fmt, 3, frame(l2Client, t.v6(), cAddr, sAddr, cPort, sPort, cIsn, 0, 0x02)));
    out.add(record(p, fmt, 2, frame(l2Server, t.v6(), sAddr, cAddr, sPort, cPort, sIsn, (cIsn + 1) & 0xFFFFFFFFL, 0x12)));
    out.add(record(p, fmt, 1, frame(l2Client, t.v6(), cAddr, sAddr, cPort, sPort, (cIsn + 1) & 0xFFFFFFFFL, (sIsn + 1) & 0xFFFFFFFFL, 0x10)));
    return out;
  }

  private static byte[] swapMacs(byte[] l2) {
    byte[] s = l2.clone();
    System.arraycopy(l2, 6, s, 0, 6);
    System.arraycopy(l2, 0, s, 6, 6);
    return s;
  }

  /** A record holding {@code frame}, timestamped {@code ticksBefore} ticks before {@code p}. */
  private static byte[][] record(Packet p, Format fmt, int ticksBefore, byte[] frame) {
    ByteBuffer src = ByteBuffer.wrap(p.body()).order(p.order());
    if (fmt.pcapng()) {
      ByteBuffer ph = ByteBuffer.wrap(p.head()).order(p.order());
      long ts = ((long) src.getInt(4) << 32 | (src.getInt(8) & 0xFFFFFFFFL)) - ticksBefore;
      int padded = (frame.length + 3) / 4 * 4;
      int len = 12 + 20 + padded;
      ByteBuffer head = ByteBuffer.allocate(8).order(p.order()).putInt(ph.getInt(0)).putInt(len);
      ByteBuffer body = ByteBuffer.allocate(len - 8).order(p.order());
      body.putInt(p.iface()).putInt((int) (ts >>> 32)).putInt((int) ts).putInt(frame.length)
          .putInt(frame.length).put(frame);
      body.position(20 + padded);
      body.putInt(len);
      return new byte[][] {head.array(), body.array()};
    }
    ByteBuffer ph = ByteBuffer.wrap(p.head()).order(p.order());
    long sec = ph.getInt(0) & 0xFFFFFFFFL, frac = ph.getInt(4) & 0xFFFFFFFFL;
    long perSec = fmt.nanos() ? 1_000_000_000L : 1_000_000L;
    long t = sec * perSec + frac - ticksBefore;
    ByteBuffer head = ByteBuffer.allocate(16).order(p.order());
    head.putInt((int) (t / perSec)).putInt((int) (t % perSec)).putInt(frame.length).putInt(frame.length);
    return new byte[][] {head.array(), frame};
  }

  /** Link-layer header, IP header and a 20-byte TCP header with no payload, checksums filled in. */
  static byte[] frame(byte[] l2, boolean v6, byte[] src, byte[] dst, int sp, int dp, long seq,
      long ack, int flags) {
    ByteBuffer tcp = ByteBuffer.allocate(20);
    tcp.putShort((short) sp).putShort((short) dp).putInt((int) seq).putInt((int) ack)
        .put((byte) 0x50).put((byte) flags).putShort((short) 64240).putShort((short) 0).putShort((short) 0);
    byte[] t = tcp.array();
    ByteBuffer ip;
    if (v6) {
      ip = ByteBuffer.allocate(40);
      ip.putInt(0x60000000).putShort((short) 20).put((byte) 6).put((byte) 64).put(src).put(dst);
    } else {
      ip = ByteBuffer.allocate(20);
      ip.put((byte) 0x45).put((byte) 0).putShort((short) 40).putShort((short) 0).putShort((short) 0x4000)
          .put((byte) 64).put((byte) 6).putShort((short) 0).put(src).put(dst);
      ip.putShort(10, (short) checksum(ip.array(), 0, 20, 0));
    }
    // TCP checksum over the pseudo-header: addresses, protocol, TCP length.
    long pseudo = sumWords(src) + sumWords(dst) + 6 + 20;
    ByteBuffer.wrap(t).putShort(16, (short) checksum(t, 0, 20, pseudo));
    byte[] out = new byte[l2.length + ip.capacity() + 20];
    System.arraycopy(l2, 0, out, 0, l2.length);
    System.arraycopy(ip.array(), 0, out, l2.length, ip.capacity());
    System.arraycopy(t, 0, out, l2.length + ip.capacity(), 20);
    return out;
  }

  private static long sumWords(byte[] b) {
    long s = 0;
    for (int i = 0; i + 1 < b.length; i += 2) s += ((b[i] & 0xFF) << 8) | (b[i + 1] & 0xFF);
    return s;
  }

  private static int checksum(byte[] b, int off, int len, long initial) {
    long s = initial;
    for (int i = off; i + 1 < off + len; i += 2) s += ((b[i] & 0xFF) << 8) | (b[i + 1] & 0xFF);
    while ((s >> 16) != 0) s = (s & 0xFFFF) + (s >> 16);
    return (int) (~s & 0xFFFF);
  }

  // ── Parsing one frame ───────────────────────────────────────────────────────

  /** Link-layer header length for the link types handled, or -1. */
  private static int l2Length(int linkType, byte[] b, int at, int len) {
    switch (linkType) {
      case 1: { // Ethernet, with any 802.1Q / 802.1ad tags
        int off = 12;
        while (off + 2 <= len) {
          int et = ((b[at + off] & 0xFF) << 8) | (b[at + off + 1] & 0xFF);
          if (et == 0x8100 || et == 0x88A8) {
            off += 4;
            continue;
          }
          return et == 0x0800 || et == 0x86DD ? off + 2 : -1;
        }
        return -1;
      }
      case 101: case 228: case 229: return 0; // raw IP
      case 113: return 16; // Linux cooked v1
      case 276: return 20; // Linux cooked v2
      case 0: case 108: return 4; // BSD loopback / null
      default: return -1;
    }
  }

  static Tcp tcp(Packet p) {
    byte[] b = p.body();
    int at = p.frameAt(), len = p.frameLen();
    int l2 = l2Length(p.linkType(), b, at, len);
    if (l2 < 0 || len < l2 + 20) return null;
    int ip = at + l2;
    int version = (b[ip] & 0xF0) >> 4;
    int tcpAt;
    byte[] src, dst;
    boolean v6;
    if (version == 4) {
      int ihl = (b[ip] & 0x0F) * 4;
      if (ihl < 20 || b[ip + 9] != 6) return null;
      int fragment = ((b[ip + 6] & 0x1F) << 8) | (b[ip + 7] & 0xFF);
      if (fragment != 0) return null;
      src = Arrays.copyOfRange(b, ip + 12, ip + 16);
      dst = Arrays.copyOfRange(b, ip + 16, ip + 20);
      tcpAt = ip + ihl;
      v6 = false;
    } else if (version == 6) {
      if (len < l2 + 40 || b[ip + 6] != 6) return null; // TCP straight after the fixed header only
      src = Arrays.copyOfRange(b, ip + 8, ip + 24);
      dst = Arrays.copyOfRange(b, ip + 24, ip + 40);
      tcpAt = ip + 40;
      v6 = true;
    } else {
      return null;
    }
    if (tcpAt + 14 > at + len) return null;
    ByteBuffer t = ByteBuffer.wrap(b, tcpAt, 14).order(ByteOrder.BIG_ENDIAN);
    int sp = Short.toUnsignedInt(t.getShort(tcpAt)), dp = Short.toUnsignedInt(t.getShort(tcpAt + 2));
    long seq = t.getInt(tcpAt + 4) & 0xFFFFFFFFL, ack = t.getInt(tcpAt + 8) & 0xFFFFFFFFL;
    int flags = b[tcpAt + 13] & 0xFF;
    return new Tcp(addr(src), addr(dst), src, dst, sp, dp, seq, ack, flags, l2, v6);
  }

  private static String addr(byte[] a) {
    StringBuilder s = new StringBuilder();
    for (byte x : a) s.append(String.format("%02x", x));
    return s.toString();
  }
}
