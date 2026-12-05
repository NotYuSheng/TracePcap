package com.tracepcap.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.analysis.service.CaptureLinkTypes.Key;
import com.tracepcap.analysis.service.SuricataService.CaptureStats;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Splitting a pcapng that mixes link types into one pcapng per type (#1273). */
class CaptureLinkTypesTest {

  private static final int ETHERNET = 1;
  private static final int RAW_IP = 101;
  private static final int LINUX_SLL = 113;

  @TempDir Path dir;

  @Test
  void theFixtureSplitsIntoItsTwoLinkTypes() throws Exception {
    File mixed = fixture("mixed-link-types.pcapng");
    assertThat(CaptureLinkTypes.linkTypes(mixed)).containsExactly(ETHERNET, RAW_IP);
    try (var parts = CaptureLinkTypes.readableParts(mixed)) {
      assertThat(parts.files()).hasSize(2);
      for (File part : parts.files()) {
        assertThat(CaptureLinkTypes.linkTypes(part)).hasSize(1);
        assertThat(packets(part)).isEqualTo(38);
      }
      assertThat(parts.dir()).exists();
    }
  }

  @Test
  void thePartsAreRemovedWhenClosed() throws Exception {
    CaptureLinkTypes.Parts parts = CaptureLinkTypes.readableParts(fixture("mixed-link-types.pcapng"));
    parts.close();
    assertThat(parts.dir()).doesNotExist();
  }

  @Test
  void packetsKeepTheirInterfaceRenumberedFromZero() throws Exception {
    // Interfaces: 0 Ethernet, 1 raw IP, 2 Ethernet. The Ethernet part has interfaces 0 and 1.
    Path f = write(pcapng(ByteOrder.LITTLE_ENDIAN,
        idb(ETHERNET), idb(RAW_IP), idb(ETHERNET),
        epb(0, "a"), epb(1, "b"), epb(2, "c"), epb(1, "d")));
    Map<Key, Long> written = split(f);
    assertThat(written).containsExactly(Map.entry(le(ETHERNET), 2L), Map.entry(le(RAW_IP), 2L));
    assertThat(epbInterfaces(CaptureLinkTypes.part(dir, le(ETHERNET)))).containsExactly(0, 1);
    assertThat(epbInterfaces(CaptureLinkTypes.part(dir, le(RAW_IP)))).containsExactly(0, 0);
  }

  @Test
  void oneLinkTypeOrAPlainPcapIsReadAsItIs() throws Exception {
    Path single = write(pcapng(ByteOrder.LITTLE_ENDIAN, idb(ETHERNET), idb(ETHERNET), epb(1, "x")));
    try (var parts = CaptureLinkTypes.readableParts(single.toFile())) {
      assertThat(parts.files()).containsExactly(single.toFile());
      assertThat(parts.dir()).isNull();
    }
    File pcap = fixture("ftp.pcap");
    assertThat(CaptureLinkTypes.isPcapng(pcap)).isFalse();
    try (var parts = CaptureLinkTypes.readableParts(pcap)) {
      assertThat(parts.files()).containsExactly(pcap);
    }
  }

  @Test
  void aCaptureCutShortKeepsEveryWholePacket() throws Exception {
    byte[] whole = pcapng(ByteOrder.LITTLE_ENDIAN,
        idb(ETHERNET), idb(LINUX_SLL), epb(0, "one"), epb(1, "two"), epb(0, "three"));
    Path cut = write(Arrays.copyOf(whole, whole.length - 10));
    assertThat(CaptureLinkTypes.linkTypes(cut.toFile())).containsExactly(ETHERNET, LINUX_SLL);
    assertThat(split(cut))
        .containsExactly(Map.entry(le(ETHERNET), 1L), Map.entry(le(LINUX_SLL), 1L));
  }

  @Test
  void aBigEndianSectionIsRead() throws Exception {
    Path f = write(pcapng(ByteOrder.BIG_ENDIAN, idb(ETHERNET), idb(RAW_IP), epb(1, "x"), epb(0, "y")));
    assertThat(CaptureLinkTypes.linkTypes(f.toFile())).containsExactly(ETHERNET, RAW_IP);
    assertThat(split(f))
        .containsExactly(Map.entry(new Key(ETHERNET, true), 1L), Map.entry(new Key(RAW_IP, true), 1L));
  }

  @Test
  void aSecondSectionNumbersItsInterfacesAfresh() throws Exception {
    // Section 2's interface 0 is raw IP: its packet must go to the raw-IP part, not Ethernet's.
    byte[] one = pcapng(ByteOrder.LITTLE_ENDIAN, idb(ETHERNET), idb(RAW_IP), epb(0, "e1"));
    byte[] two = pcapng(ByteOrder.LITTLE_ENDIAN, idb(RAW_IP), epb(0, "r2"));
    Path f = write(concat(one, two));
    assertThat(split(f))
        .containsExactly(Map.entry(le(ETHERNET), 1L), Map.entry(le(RAW_IP), 1L));
  }

  @Test
  void oneLinkTypeWithTwoSnapshotLengthsIsRewrittenToTheLargest() throws Exception {
    // libpcap refuses a second interface whose snapshot length differs: 0 packets.
    Path f = write(pcapng(ByteOrder.LITTLE_ENDIAN,
        idb(ETHERNET, 65535), idb(ETHERNET, 262144), epb(0, "a"), epb(1, "b")));
    assertThat(CaptureLinkTypes.readableWhole(CaptureLinkTypes.interfaces(f.toFile()))).isFalse();
    try (var parts = CaptureLinkTypes.readableParts(f.toFile())) {
      assertThat(parts.files()).hasSize(1);
      var ifaces = CaptureLinkTypes.interfaces(parts.files().get(0));
      assertThat(ifaces).extracting(CaptureLinkTypes.Iface::snaplen).containsExactly(262144L, 262144L);
      assertThat(CaptureLinkTypes.readableWhole(ifaces)).isTrue();
    }
  }

  @Test
  void sectionsInTwoByteOrdersGoToSeparateParts() throws Exception {
    // libpcap refuses a file whose sections differ in byte order.
    byte[] le = pcapng(ByteOrder.LITTLE_ENDIAN, idb(ETHERNET), epb(0, "l"));
    byte[] be = pcapng(ByteOrder.BIG_ENDIAN, idb(ETHERNET), epb(0, "b"));
    Path f = write(concat(le, be));
    assertThat(split(f))
        .containsExactly(Map.entry(le(ETHERNET), 1L), Map.entry(new Key(ETHERNET, true), 1L));
    try (var parts = CaptureLinkTypes.readableParts(f.toFile())) {
      assertThat(parts.files()).hasSize(2);
    }
  }

  @Test
  void anAlertSeenInTwoPartsIsKeptAndCountedOnce() {
    SuricataService.Eve eve = SuricataService.Eve.empty();
    var alert = new SuricataService.AlertEvent(null, "10.0.0.1", 1, "10.0.0.2", 2, 1L, 1, 1, "sig",
        null, 1, Map.of(), null, null, null, null, null);
    eve.alertEvents().put("k", new ArrayList<>(List.of(alert, alert)));
    eve.alertTotals().put("k", 2);
    SuricataService.dropRepeats(eve);
    assertThat(eve.alertEvents().get("k")).containsExactly(alert);
    assertThat(eve.alertTotals().get("k")).isEqualTo(1);
  }

  @Test
  void splitRunsCountersAddUp() {
    CaptureStats a = new CaptureStats(38L, 0L, 2L, null, 0L, 0L);
    CaptureStats b = new CaptureStats(39427L, 3L, 300L, 5L, null, 0L);
    assertThat(CaptureStats.sum(a, b)).isEqualTo(new CaptureStats(39465L, 3L, 302L, 5L, 0L, 0L));
    assertThat(CaptureStats.sum(null, b)).isEqualTo(b);
    assertThat(CaptureStats.sum(a, null)).isEqualTo(a);
  }

  // ── pcapng by hand ─────────────────────────────────────────────────────────

  private record Block(int type, byte[] body) {}

  private static Block idb(int linkType) {
    return idb(linkType, 65535);
  }

  private static Block idb(int linkType, int snaplen) {
    return new Block(1, ByteBuffer.allocate(8).putShort((short) linkType).putShort((short) 0)
        .putInt(snaplen).array());
  }

  private static Key le(int linkType) {
    return new Key(linkType, false);
  }

  private Map<Key, Long> split(Path f) throws Exception {
    var ifaces = CaptureLinkTypes.interfaces(f.toFile());
    Map<Key, Long> snaplens = new java.util.HashMap<>();
    ifaces.forEach(i -> snaplens.merge(i.key(), i.snaplen(), Math::max));
    return CaptureLinkTypes.split(f.toFile(), dir, snaplens);
  }

  private static Block epb(int iface, String payload) {
    byte[] data = payload.getBytes();
    int padded = (data.length + 3) / 4 * 4;
    ByteBuffer b = ByteBuffer.allocate(20 + padded);
    b.putInt(iface).putInt(0).putInt(1).putInt(data.length).putInt(data.length).put(data);
    return new Block(6, b.array());
  }

  /** A section: its header, then the blocks; each block's fields written in {@code order}. */
  private static byte[] pcapng(ByteOrder order, Block... blocks) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    ByteBuffer shb = ByteBuffer.allocate(28).order(order);
    shb.putInt(0x0A0D0D0A).putInt(28).putInt(0x1A2B3C4D).putShort((short) 1).putShort((short) 0)
        .putLong(-1L).putInt(28);
    out.writeBytes(shb.array());
    for (Block bl : blocks) {
      // The bodies are built big-endian; re-encode their 32/16-bit fields in the section's order.
      byte[] body = reorder(bl, order);
      int len = 12 + body.length;
      ByteBuffer b = ByteBuffer.allocate(len).order(order);
      b.putInt(bl.type()).putInt(len).put(body).putInt(len);
      out.writeBytes(b.array());
    }
    return out.toByteArray();
  }

  private static byte[] reorder(Block bl, ByteOrder order) {
    if (order == ByteOrder.BIG_ENDIAN) return bl.body();
    ByteBuffer src = ByteBuffer.wrap(bl.body());
    ByteBuffer dst = ByteBuffer.allocate(bl.body().length).order(order);
    if (bl.type() == 1) {
      dst.putShort(src.getShort()).putShort(src.getShort()).putInt(src.getInt());
    } else {
      for (int i = 0; i < 5; i++) dst.putInt(src.getInt());
      dst.put(src);
    }
    return dst.array();
  }

  private static byte[] concat(byte[] a, byte[] b) {
    byte[] out = Arrays.copyOf(a, a.length + b.length);
    System.arraycopy(b, 0, out, a.length, b.length);
    return out;
  }

  private Path write(byte[] bytes) throws Exception {
    Path f = Files.createTempFile(dir, "in-", ".pcapng");
    Files.write(f, bytes);
    return f;
  }

  /** The interface id of each Enhanced Packet Block in a little-endian pcapng. */
  private static List<Integer> epbInterfaces(Path f) throws Exception {
    ByteBuffer b = ByteBuffer.wrap(Files.readAllBytes(f)).order(ByteOrder.LITTLE_ENDIAN);
    List<Integer> ids = new ArrayList<>();
    while (b.remaining() >= 12) {
      int start = b.position();
      int type = b.getInt(start), len = b.getInt(start + 4);
      if (type == 6) ids.add(b.getInt(start + 8));
      b.position(start + len);
    }
    return ids;
  }

  private static long packets(File f) throws Exception {
    return epbInterfaces(f.toPath()).size();
  }

  private File fixture(String name) throws Exception {
    Path out = dir.resolve(name);
    try (InputStream in = getClass().getResourceAsStream("/fixtures/" + name)) {
      assertThat(in).as(name).isNotNull();
      Files.copy(in, out);
    }
    return out.toFile();
  }
}
