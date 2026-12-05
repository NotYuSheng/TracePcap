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
import java.util.List;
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
 * flow's first packet: SYN, SYN+ACK and ACK, with the sequence numbers that first packet implies,
 * and window scaling and SACK offered both ways, as Suricata assumes for a mid-stream pickup. Which
 * side is the server is Suricata's own first guess, the first packet's sender is the client, unless
 * the ports say otherwise ({@link #senderIsServer}): an infrastructure service port
 * ({@link ServicePorts}), or a port below 1024 against one above. Only a flow whose first packet in
 * the capture carries an ACK and no SYN, RST or FIN, on the link types whose headers can be copied,
 * gets one; the rest are left as they were. A capture that can't be read to its end isn't primed.
 * At most {@link #MAX_FLOWS} connections are tracked: past that, later ones are passed through.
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
  /** Connections tracked per capture (a 16 MB table); a scan capture past it isn't primed further. */
  static final int MAX_FLOWS = 1_000_000;

  static Primed prime(File capture) {
    Path dir = null;
    try {
      Format format = Format.of(capture);
      if (format == null) return Primed.asIs(capture);
      if (!anyToPrime(capture, format)) return Primed.asIs(capture);
      Path tmp = Path.of(System.getProperty("java.io.tmpdir"));
      if (Files.getFileStore(tmp).getUsableSpace() < capture.length() * 2) {
        log.warn("Not enough room in {} to give {} its handshakes; Suricata reads it as it is", tmp,
            capture.getName());
        return Primed.asIs(capture);
      }
      dir = Files.createTempDirectory("suricata-primed-");
      Path out = dir.resolve(capture.getName());
      long added = write(capture, format, out);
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
          int raw = ByteBuffer.wrap(h).order(o).getInt(20);
          if ((raw & 0x10000000) != 0) return null; // frames end in an FCS: added ones would lack it
          int link = raw & 0x0FFFFFFF;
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

  /**
   * Reads every record, handing packets and other records to {@code sink}. True when it reached a
   * clean end of file; false when it stopped at a record it couldn't read.
   */
  private static boolean read(File f, Format fmt, PacketSink sink) throws IOException {
    try (DataInputStream in = new DataInputStream(new BufferedInputStream(Files.newInputStream(f.toPath()), 1 << 16))) {
      if (!fmt.pcapng()) {
        sink.other(in.readNBytes(24), new byte[0]);
        while (true) {
          byte[] head = in.readNBytes(16);
          if (head.length == 0) return true;
          if (head.length < 16) return true; // cut short at the end: libpcap stops there too
          int incl = ByteBuffer.wrap(head).order(fmt.order()).getInt(8);
          if (incl < 0 || incl > MAX_RECORD) return false;
          byte[] body = in.readNBytes(incl);
          if (body.length < incl) return true;
          sink.packet(new Packet(head, body, 0, incl, fmt.linkType(), fmt.order(), 0));
        }
      }
      ByteOrder order = ByteOrder.LITTLE_ENDIAN;
      List<Integer> links = new ArrayList<>();
      while (true) {
        byte[] head = in.readNBytes(8);
        if (head.length == 0) return true;
        if (head.length < 8) return true;
        if (head[0] == 0x0A && head[1] == 0x0D && head[2] == 0x0D && head[3] == 0x0A) {
          byte[] bom = in.readNBytes(4);
          if (bom.length < 4) return true;
          order = ByteBuffer.wrap(bom).order(ByteOrder.LITTLE_ENDIAN).getInt() == 0x1A2B3C4D
              ? ByteOrder.LITTLE_ENDIAN : ByteOrder.BIG_ENDIAN;
          int len = ByteBuffer.wrap(head).order(order).getInt(4);
          if (len < 12 || len > MAX_RECORD) return false;
          byte[] rest = in.readNBytes(len - 12);
          if (rest.length < len - 12) return true;
          links.clear();
          byte[] body = new byte[4 + rest.length];
          System.arraycopy(bom, 0, body, 0, 4);
          System.arraycopy(rest, 0, body, 4, rest.length);
          sink.other(head, body);
          continue;
        }
        ByteBuffer h = ByteBuffer.wrap(head).order(order);
        int type = h.getInt(0), len = h.getInt(4);
        if (len < 12 || len % 4 != 0 || len > MAX_RECORD) return false;
        byte[] body = in.readNBytes(len - 8);
        if (body.length < len - 8) return true;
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
      return true;
    }
  }

  // ── Finding the flows ───────────────────────────────────────────────────────

  /**
   * The connections seen so far, as 64-bit hashes of their two endpoints (either way round), in an
   * open-addressing table: a few bytes each, where string keys cost hundreds on a scan capture.
   */
  static final class Flows {
    private long[] table = new long[1 << 12];
    private int size;

    /** True when {@code t}'s connection hadn't been seen; false when it had, or the table is full. */
    boolean firstOf(Tcp t) {
      if (size >= MAX_FLOWS) return false;
      if (size * 2 >= table.length) grow();
      return insert(table, hash(t));
    }

    private boolean insert(long[] into, long h) {
      int mask = into.length - 1;
      for (int i = (int) (h ^ (h >>> 32)) & mask; ; i = (i + 1) & mask) {
        if (into[i] == h) return false;
        if (into[i] == 0) {
          into[i] = h;
          if (into == table) size++;
          return true;
        }
      }
    }

    private void grow() {
      long[] bigger = new long[table.length * 2];
      for (long h : table) if (h != 0) insert(bigger, h);
      table = bigger;
    }

    boolean full() {
      return size >= MAX_FLOWS;
    }

    private static long hash(Tcp t) {
      long a = endpoint(t.srcAddr(), t.srcPort()), b = endpoint(t.dstAddr(), t.dstPort());
      long lo = Math.min(a, b), hi = Math.max(a, b);
      long h = lo * 0x9E3779B97F4A7C15L ^ Long.rotateLeft(hi * 0xC2B2AE3D27D4EB4FL, 31);
      return h == 0 ? 1 : h;
    }

    private static long endpoint(byte[] addr, int port) {
      long h = 0xCBF29CE484222325L;
      for (byte x : addr) h = (h ^ (x & 0xFF)) * 0x100000001B3L;
      return (h ^ port) * 0x100000001B3L;
    }
  }

  /** The TCP facts of one packet, and where its link-layer header ends. */
  record Tcp(byte[] srcAddr, byte[] dstAddr, int srcPort, int dstPort,
      long seq, long ack, int flags, int l2Len, boolean v6) {
    boolean syn() { return (flags & 0x02) != 0; }

    boolean ackFlag() { return (flags & 0x10) != 0; }
  }

  /** A connection's first packet in the capture that says it was joined mid-stream. */
  static boolean joinedMidStream(Tcp t) {
    return (t.flags() & (0x02 | 0x04 | 0x01)) == 0 && t.ackFlag() && t.ack() != 0; // no SYN, RST, FIN
  }

  /** Whether any connection would get a handshake: stops at the first. */
  private static boolean anyToPrime(File f, Format fmt) throws IOException {
    Flows flows = new Flows();
    boolean[] found = {false};
    try {
      read(f, fmt, p -> {
        Tcp t = tcp(p);
        if (t != null && flows.firstOf(t) && joinedMidStream(t)) {
          found[0] = true;
          throw new FoundOne();
        }
      });
    } catch (FoundOne stop) {
      // that's all it needed to know
    }
    return found[0];
  }

  private static final class FoundOne extends RuntimeException {
    FoundOne() {
      super(null, null, false, false);
    }
  }

  // ── Writing ─────────────────────────────────────────────────────────────────

  private static long write(File f, Format fmt, Path outPath) throws IOException {
    Flows flows = new Flows();
    long[] added = {0};
    boolean whole;
    try (OutputStream out = new BufferedOutputStream(Files.newOutputStream(outPath), 1 << 16)) {
      whole = read(f, fmt, new PacketSink() {
        @Override
        public void packet(Packet p) throws IOException {
          Tcp t = tcp(p);
          // Decided at each connection's first packet: a port reused later with a SYN is a new one.
          if (t != null && flows.firstOf(t) && joinedMidStream(t)) {
            for (byte[][] rec : handshake(p, t, fmt)) {
              out.write(rec[0]);
              out.write(rec[1]);
              added[0]++;
            }
          }
          out.write(p.head());
          out.write(p.body());
        }

        @Override
        public void other(byte[] head, byte[] body) throws IOException {
          // A section header's length is now wrong: -1 says "not given", as most writers leave it.
          if (fmt.pcapng() && head[0] == 0x0A && head[1] == 0x0D && body.length >= 16) {
            Arrays.fill(body, 8, 16, (byte) 0xFF);
          }
          out.write(head);
          out.write(body);
        }
      });
    }
    // A copy that stopped early would hide the rest of the capture from Suricata.
    if (!whole) throw new IOException("couldn't read it to its end");
    if (flows.full()) {
      log.info("{} has over {} TCP connections; the ones after that weren't given handshakes",
          f.getName(), MAX_FLOWS);
    }
    return added[0];
  }

  /**
   * Whether the first packet's sender is the server: only on clear evidence, the side on an
   * infrastructure service port when only one is, else on a port below 1024 when only one is.
   * Otherwise the sender is the client, Suricata's own first guess: between two high ports the
   * lower isn't reliably the server's (a client on 33000 calling gRPC on 50051).
   */
  static boolean senderIsServer(int srcPort, int dstPort) {
    boolean srcInfra = ServicePorts.isInfrastructure(srcPort), dstInfra = ServicePorts.isInfrastructure(dstPort);
    if (srcInfra != dstInfra) return srcInfra;
    boolean srcLow = srcPort < 1024, dstLow = dstPort < 1024;
    return srcLow && !dstLow;
  }

  /** The three records to put before {@code p}: SYN, SYN+ACK, ACK. */
  private static List<byte[][]> handshake(Packet p, Tcp t, Format fmt) {
    boolean senderIsClient = !senderIsServer(t.srcPort(), t.dstPort());
    byte[] cAddr = senderIsClient ? t.srcAddr() : t.dstAddr();
    byte[] sAddr = senderIsClient ? t.dstAddr() : t.srcAddr();
    int cPort = senderIsClient ? t.srcPort() : t.dstPort();
    int sPort = senderIsClient ? t.dstPort() : t.srcPort();
    long cIsn = ((senderIsClient ? t.seq() : t.ack()) - 1) & 0xFFFFFFFFL;
    long sIsn = ((senderIsClient ? t.ack() : t.seq()) - 1) & 0xFFFFFFFFL;
    byte[] l2 = Arrays.copyOfRange(p.body(), p.frameAt(), p.frameAt() + t.l2Len());
    // The link-layer header is the first packet's; the other side's frames say they're from it.
    byte[] l2Reverse = reverse(l2, p.linkType());
    byte[] l2Client = senderIsClient ? l2 : l2Reverse;
    byte[] l2Server = senderIsClient ? l2Reverse : l2;
    List<byte[][]> out = new ArrayList<>();
    out.add(record(p, fmt, 3, frame(l2Client, t.v6(), cAddr, sAddr, cPort, sPort, cIsn, 0, 0x02, true)));
    out.add(record(p, fmt, 2, frame(l2Server, t.v6(), sAddr, cAddr, sPort, cPort, sIsn, (cIsn + 1) & 0xFFFFFFFFL, 0x12, true)));
    out.add(record(p, fmt, 1, frame(l2Client, t.v6(), cAddr, sAddr, cPort, sPort, (cIsn + 1) & 0xFFFFFFFFL, (sIsn + 1) & 0xFFFFFFFFL, 0x10, false)));
    return out;
  }

  /** The link-layer header as the other side's frame: Ethernet MACs swapped, Linux cooked flipped. */
  private static byte[] reverse(byte[] l2, int linkType) {
    byte[] s = l2.clone();
    if (linkType == 1 && l2.length >= 12) {
      System.arraycopy(l2, 6, s, 0, 6);
      System.arraycopy(l2, 0, s, 6, 6);
    } else if (linkType == 113 && l2.length >= 2) { // SLL v1: packet type in bytes 0-1
      s[1] = flipDirection(l2[1]);
    } else if (linkType == 276 && l2.length >= 11) { // SLL v2: packet type in byte 10
      s[10] = flipDirection(l2[10]);
    }
    return s;
  }

  /** Linux packet types: 0 sent to this host, 4 sent by it; anything else is left as it was. */
  private static byte flipDirection(byte type) {
    return type == 0 ? 4 : type == 4 ? 0 : type;
  }

  /** A record holding {@code frame}, timestamped {@code ticksBefore} ticks before {@code p}. */
  private static byte[][] record(Packet p, Format fmt, int ticksBefore, byte[] frame) {
    ByteBuffer src = ByteBuffer.wrap(p.body()).order(p.order());
    if (fmt.pcapng()) {
      ByteBuffer ph = ByteBuffer.wrap(p.head()).order(p.order());
      long ts = Math.max(0, ((long) src.getInt(4) << 32 | (src.getInt(8) & 0xFFFFFFFFL)) - ticksBefore);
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
    long t = Math.max(0, sec * perSec + frac - ticksBefore);
    ByteBuffer head = ByteBuffer.allocate(16).order(p.order());
    head.putInt((int) (t / perSec)).putInt((int) (t % perSec)).putInt(frame.length).putInt(frame.length);
    return new byte[][] {head.array(), frame};
  }

  /**
   * Link-layer header, IP header and a TCP header with no payload, checksums filled in. With
   * {@code options} (the SYN and SYN+ACK): MSS, SACK permitted and window scale 14, so window
   * values later in the flow are read scaled, as Suricata assumes for a mid-stream pickup.
   */
  static byte[] frame(byte[] l2, boolean v6, byte[] src, byte[] dst, int sp, int dp, long seq,
      long ack, int flags, boolean options) {
    byte[] opts = options
        ? new byte[] {2, 4, 0x05, (byte) 0xB4, 4, 2, 1, 3, 3, 14, 1, 1} // MSS 1460, SACK ok, NOP, WS 14
        : new byte[0];
    int tcpLen = 20 + opts.length;
    ByteBuffer tcp = ByteBuffer.allocate(tcpLen);
    tcp.putShort((short) sp).putShort((short) dp).putInt((int) seq).putInt((int) ack)
        .put((byte) ((tcpLen / 4) << 4)).put((byte) flags).putShort((short) 64240).putShort((short) 0)
        .putShort((short) 0).put(opts);
    byte[] t = tcp.array();
    ByteBuffer ip;
    if (v6) {
      ip = ByteBuffer.allocate(40);
      ip.putInt(0x60000000).putShort((short) tcpLen).put((byte) 6).put((byte) 64).put(src).put(dst);
    } else {
      ip = ByteBuffer.allocate(20);
      ip.put((byte) 0x45).put((byte) 0).putShort((short) (20 + tcpLen)).putShort((short) 0).putShort((short) 0x4000)
          .put((byte) 64).put((byte) 6).putShort((short) 0).put(src).put(dst);
      ip.putShort(10, (short) checksum(ip.array(), 0, 20, 0));
    }
    // TCP checksum over the pseudo-header: addresses, protocol, TCP length.
    long pseudo = sumWords(src) + sumWords(dst) + 6 + tcpLen;
    ByteBuffer.wrap(t).putShort(16, (short) checksum(t, 0, tcpLen, pseudo));
    byte[] out = new byte[l2.length + ip.capacity() + tcpLen];
    System.arraycopy(l2, 0, out, 0, l2.length);
    System.arraycopy(ip.array(), 0, out, l2.length, ip.capacity());
    System.arraycopy(t, 0, out, l2.length + ip.capacity(), tcpLen);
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
    return new Tcp(src, dst, sp, dp, seq, ack, flags, l2, v6);
  }
}
