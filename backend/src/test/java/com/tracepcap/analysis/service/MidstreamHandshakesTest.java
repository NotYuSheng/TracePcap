package com.tracepcap.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** A handshake before each mid-stream TCP connection, in the copy Suricata reads (#1277). */
class MidstreamHandshakesTest {

  @TempDir Path dir;

  private static final int CLIENT = 0x0A000025; // 10.0.0.37
  private static final int SERVER = 0x0A000024; // 10.0.0.36

  /** One TCP packet as captured: who sent it, ports, seq/ack, flags. */
  private record Seg(int src, int dst, int sp, int dp, long seq, long ack, int flags) {}

  @Test
  void aMidStreamConnectionGetsSynSynAckAckFromItsSender() throws Exception {
    // The capture joins mid-stream: the client's Bind to :135 is the first packet.
    Path in = pcap(List.of(
        new Seg(CLIENT, SERVER, 56207, 135, 1000, 5000, 0x18),
        new Seg(SERVER, CLIENT, 135, 56207, 5000, 1072, 0x18)));
    try (var primed = MidstreamHandshakes.prime(in.toFile())) {
      assertThat(primed.added()).isEqualTo(3);
      List<Seg> out = read(primed.file().toPath());
      assertThat(out).hasSize(5);
      // SYN from the client with ISN = first seq - 1; SYN+ACK from the server, ISN = the ack - 1.
      assertThat(out.get(0)).isEqualTo(new Seg(CLIENT, SERVER, 56207, 135, 999, 0, 0x02));
      assertThat(out.get(1)).isEqualTo(new Seg(SERVER, CLIENT, 135, 56207, 4999, 1000, 0x12));
      assertThat(out.get(2)).isEqualTo(new Seg(CLIENT, SERVER, 56207, 135, 1000, 5000, 0x10));
      assertThat(out.get(3).seq()).isEqualTo(1000);
    }
  }

  @Test
  void aCaptureThatBeganWithTheServersReplyIsTurnedTheRightWayRound() throws Exception {
    // First packet: from :445 (a service port) to an ephemeral one. The receiver is the client.
    Path in = pcap(List.of(new Seg(SERVER, CLIENT, 445, 50001, 7000, 3000, 0x18)));
    try (var primed = MidstreamHandshakes.prime(in.toFile())) {
      List<Seg> out = read(primed.file().toPath());
      assertThat(out.get(0)).isEqualTo(new Seg(CLIENT, SERVER, 50001, 445, 2999, 0, 0x02));
      assertThat(out.get(1)).isEqualTo(new Seg(SERVER, CLIENT, 445, 50001, 6999, 3000, 0x12));
    }
  }

  @Test
  void aConnectionWithItsOwnHandshakeIsLeftAlone() throws Exception {
    Path in = pcap(List.of(
        new Seg(CLIENT, SERVER, 40000, 80, 1, 0, 0x02),
        new Seg(SERVER, CLIENT, 80, 40000, 9, 2, 0x12),
        new Seg(CLIENT, SERVER, 40000, 80, 2, 10, 0x10)));
    try (var primed = MidstreamHandshakes.prime(in.toFile())) {
      assertThat(primed.added()).isZero();
      assertThat(primed.file()).isEqualTo(in.toFile());
      assertThat(primed.dir()).isNull();
    }
  }

  @Test
  void eachConnectionOnceAndAPacketWithoutAckIsNotGuessedAt() throws Exception {
    Path in = pcap(List.of(
        new Seg(CLIENT, SERVER, 1111, 22, 10, 20, 0x18),
        new Seg(SERVER, CLIENT, 22, 1111, 20, 11, 0x18),
        new Seg(CLIENT, SERVER, 1112, 22, 10, 0, 0x04))); // a bare RST: no ack to build from
    try (var primed = MidstreamHandshakes.prime(in.toFile())) {
      assertThat(primed.added()).isEqualTo(3);
      assertThat(read(primed.file().toPath())).hasSize(6);
    }
  }

  @Test
  void pcapngPacketsGoOnTheSameInterfaceJustBefore() throws Exception {
    Path in = dir.resolve("in.pcapng");
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.writeBytes(block(0x0A0D0D0A, ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN)
        .putInt(0x1A2B3C4D).putShort((short) 1).putShort((short) 0).putLong(-1).array()));
    out.writeBytes(block(1, ByteBuffer.allocate(8).order(ByteOrder.LITTLE_ENDIAN)
        .putShort((short) 1).putShort((short) 0).putInt(65535).array()));
    byte[] frame = ethernet(new Seg(CLIENT, SERVER, 50000, 3389, 100, 200, 0x18));
    out.writeBytes(block(6, epbBody(0, 1_000_000L, frame)));
    Files.write(in, out.toByteArray());
    try (var primed = MidstreamHandshakes.prime(in.toFile())) {
      assertThat(primed.added()).isEqualTo(3);
      ByteBuffer b = ByteBuffer.wrap(Files.readAllBytes(primed.file().toPath())).order(ByteOrder.LITTLE_ENDIAN);
      List<Long> times = new ArrayList<>();
      List<Integer> flags = new ArrayList<>();
      int at = 0;
      while (at + 12 <= b.capacity()) {
        int type = b.getInt(at), len = b.getInt(at + 4);
        if (type == 6) {
          times.add(((long) b.getInt(at + 12) << 32) | (b.getInt(at + 16) & 0xFFFFFFFFL));
          flags.add(b.get(at + 28 + 14 + 20 + 13) & 0xFF);
        }
        at += len;
      }
      assertThat(times).containsExactly(999_997L, 999_998L, 999_999L, 1_000_000L);
      assertThat(flags).containsExactly(0x02, 0x12, 0x10, 0x18);
    }
  }

  @Test
  void theServerIsGuessedFromThePortsNotFromWhoSpokeFirst() {
    assertThat(MidstreamHandshakes.senderIsServer(445, 50001)).isTrue(); // infrastructure port
    assertThat(MidstreamHandshakes.senderIsServer(50001, 445)).isFalse();
    assertThat(MidstreamHandshakes.senderIsServer(992, 40000)).isTrue(); // below 1024
    // Two high ports say nothing: the sender is the client (a client on 33000 calling gRPC on 50051).
    assertThat(MidstreamHandshakes.senderIsServer(33000, 50051)).isFalse();
    assertThat(MidstreamHandshakes.senderIsServer(56208, 49668)).isFalse();
    assertThat(MidstreamHandshakes.senderIsServer(5000, 5000)).isFalse();
  }

  @Test
  void theSynAndSynAckOfferWindowScalingAndSack() throws Exception {
    Path in = pcap(List.of(new Seg(CLIENT, SERVER, 56207, 135, 1000, 5000, 0x18)));
    try (var primed = MidstreamHandshakes.prime(in.toFile())) {
      ByteBuffer b = ByteBuffer.wrap(Files.readAllBytes(primed.file().toPath()));
      int syn = 24 + 16 + 14 + 20; // pcap header, record header, Ethernet, IPv4: the SYN's TCP header
      assertThat((b.get(syn + 12) & 0xF0) >> 4).as("data offset, words").isEqualTo(8);
      byte[] opts = Arrays.copyOfRange(b.array(), syn + 20, syn + 32);
      assertThat(opts).containsSequence(3, 3, 14).containsSequence(4, 2);
    }
  }

  @Test
  void aConnectionJoinedMidStreamIsPrimedEvenIfItsPortsReconnectLater() throws Exception {
    // The capture starts inside one session; the same ports later open a new one with a SYN.
    Path in = pcap(List.of(
        new Seg(CLIENT, SERVER, 50000, 135, 10, 20, 0x18),
        new Seg(CLIENT, SERVER, 50000, 135, 11, 0, 0x01 | 0x10),
        new Seg(CLIENT, SERVER, 50000, 135, 500, 0, 0x02)));
    try (var primed = MidstreamHandshakes.prime(in.toFile())) {
      assertThat(primed.added()).isEqualTo(3);
    }
  }

  @Test
  void aResetOrFinFirstIsNotGivenAHandshake() throws Exception {
    Path in = pcap(List.of(
        new Seg(CLIENT, SERVER, 1200, 445, 10, 20, 0x14), // RST+ACK: backscatter, never opened
        new Seg(CLIENT, SERVER, 1201, 445, 10, 20, 0x11))); // FIN+ACK: closing
    try (var primed = MidstreamHandshakes.prime(in.toFile())) {
      assertThat(primed.added()).isZero();
    }
  }

  @Test
  void aRecordItCantReadMidFileLeavesTheCaptureAsItIs() throws Exception {
    Path in = pcap(List.of(new Seg(CLIENT, SERVER, 56207, 135, 1000, 5000, 0x18)));
    byte[] bad = ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN).putInt(1).putInt(0)
        .putInt(-5).putInt(0).array(); // a negative length, with more after it
    Files.write(in, bad, java.nio.file.StandardOpenOption.APPEND);
    Files.write(in, new byte[64], java.nio.file.StandardOpenOption.APPEND);
    try (var primed = MidstreamHandshakes.prime(in.toFile())) {
      assertThat(primed.file()).isEqualTo(in.toFile());
      assertThat(primed.added()).isZero();
    }
  }

  @Test
  void aCaptureCutShortAtTheEndIsStillPrimed() throws Exception {
    Path in = pcap(List.of(
        new Seg(CLIENT, SERVER, 56207, 135, 1000, 5000, 0x18),
        new Seg(SERVER, CLIENT, 135, 56207, 5000, 1072, 0x18)));
    byte[] all = Files.readAllBytes(in);
    Files.write(in, Arrays.copyOf(all, all.length - 10));
    try (var primed = MidstreamHandshakes.prime(in.toFile())) {
      assertThat(primed.added()).isEqualTo(3);
    }
  }

  @Test
  void theAddedPacketsComeOffSuricatasCount() {
    var s = new SuricataService.CaptureStats(103L, 0L, 1L, 0L, 0L, 0L);
    assertThat(SuricataService.CaptureStats.withoutAdded(s, 3).packets()).isEqualTo(100L);
    assertThat(SuricataService.CaptureStats.withoutAdded(s, 0)).isSameAs(s);
  }

  @Test
  void ipv6OnRawIpGetsAnIpv6Handshake() throws Exception {
    byte[] c6 = new byte[16], s6 = new byte[16];
    c6[0] = (byte) 0xfd; c6[15] = 1; s6[0] = (byte) 0xfd; s6[15] = 2;
    ByteBuffer ip = ByteBuffer.allocate(60);
    ip.putInt(0x60000000).putShort((short) 20).put((byte) 6).put((byte) 64).put(c6).put(s6);
    ip.putShort((short) 40000).putShort((short) 443).putInt(50).putInt(70).put((byte) 0x50).put((byte) 0x18)
        .putShort((short) 1000).putInt(0);
    Path in = dir.resolve("v6.pcap");
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.writeBytes(pcapHeader(101));
    out.writeBytes(recordHeader(1, 0, 60));
    out.writeBytes(ip.array());
    Files.write(in, out.toByteArray());
    try (var primed = MidstreamHandshakes.prime(in.toFile())) {
      assertThat(primed.added()).isEqualTo(3);
      byte[] all = Files.readAllBytes(primed.file().toPath());
      ByteBuffer b = ByteBuffer.wrap(all);
      // First record after the 24-byte header and 16-byte record header: an IPv6 SYN to :443.
      assertThat(b.get(40) & 0xF0).isEqualTo(0x60);
      assertThat(Short.toUnsignedInt(b.getShort(40 + 40 + 2))).isEqualTo(443);
      assertThat(b.get(40 + 40 + 13) & 0xFF).isEqualTo(0x02);
    }
  }

  // ── captures by hand (little-endian pcap, Ethernet + IPv4 + TCP) ───────────

  private Path pcap(List<Seg> segs) throws Exception {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.writeBytes(pcapHeader(1));
    int usec = 100;
    for (Seg s : segs) {
      byte[] f = ethernet(s);
      out.writeBytes(recordHeader(1_700_000_000, usec, f.length));
      out.writeBytes(f);
      usec += 100;
    }
    Path p = Files.createTempFile(dir, "in-", ".pcap");
    Files.write(p, out.toByteArray());
    return p;
  }

  private static byte[] pcapHeader(int link) {
    return ByteBuffer.allocate(24).order(ByteOrder.LITTLE_ENDIAN).putInt(0xA1B2C3D4).putShort((short) 2)
        .putShort((short) 4).putInt(0).putInt(0).putInt(65535).putInt(link).array();
  }

  private static byte[] recordHeader(int sec, int usec, int len) {
    return ByteBuffer.allocate(16).order(ByteOrder.LITTLE_ENDIAN).putInt(sec).putInt(usec).putInt(len)
        .putInt(len).array();
  }

  private static byte[] ethernet(Seg s) {
    ByteBuffer f = ByteBuffer.allocate(14 + 20 + 20);
    f.put(new byte[] {2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1}).putShort((short) 0x0800);
    f.put((byte) 0x45).put((byte) 0).putShort((short) 40).putInt(0).put((byte) 64).put((byte) 6)
        .putShort((short) 0).putInt(s.src()).putInt(s.dst());
    f.putShort((short) s.sp()).putShort((short) s.dp()).putInt((int) s.seq()).putInt((int) s.ack())
        .put((byte) 0x50).put((byte) s.flags()).putShort((short) 1000).putInt(0);
    return f.array();
  }

  private static List<Seg> read(Path p) throws Exception {
    ByteBuffer b = ByteBuffer.wrap(Files.readAllBytes(p)).order(ByteOrder.LITTLE_ENDIAN);
    List<Seg> out = new ArrayList<>();
    int at = 24;
    while (at + 16 <= b.capacity()) {
      int len = b.getInt(at + 8);
      int f = at + 16;
      ByteBuffer be = ByteBuffer.wrap(b.array()).order(ByteOrder.BIG_ENDIAN);
      int src = be.getInt(f + 26), dst = be.getInt(f + 30);
      int t = f + 34;
      out.add(new Seg(src, dst, Short.toUnsignedInt(be.getShort(t)), Short.toUnsignedInt(be.getShort(t + 2)),
          be.getInt(t + 4) & 0xFFFFFFFFL, be.getInt(t + 8) & 0xFFFFFFFFL, b.get(t + 13) & 0xFF));
      at = f + len;
    }
    return out;
  }

  private static byte[] block(int type, byte[] body) {
    int padded = (body.length + 3) / 4 * 4, len = 12 + padded;
    return ByteBuffer.allocate(len).order(ByteOrder.LITTLE_ENDIAN).putInt(type).putInt(len).put(body)
        .position(8 + padded).putInt(len).array();
  }

  private static byte[] epbBody(int iface, long ts, byte[] frame) {
    return ByteBuffer.allocate(20 + frame.length).order(ByteOrder.LITTLE_ENDIAN).putInt(iface)
        .putInt((int) (ts >>> 32)).putInt((int) ts).putInt(frame.length).putInt(frame.length).put(frame)
        .array();
  }
}
