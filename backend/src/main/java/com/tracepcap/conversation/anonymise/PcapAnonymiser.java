package com.tracepcap.conversation.anonymise;

import com.tracepcap.common.net.Cidr;
import com.tracepcap.common.net.IpLocality;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Rewrites a classic pcap so it can be handed to someone outside (#1485):
 *
 * <ul>
 *   <li>Every host address, IPv4 and IPv6, in IP headers, ARP and DNS answers, replaced
 *       prefix-preserving ({@link CryptoPan}). Addresses that name no host (unspecified, broadcast,
 *       multicast) stay, so the traffic still reads as what it was; an IPv6 link-local address
 *       keeps {@code fe80::/64} and loses its interface id.
 *   <li>Every unicast MAC replaced by a keyed hash, marked locally administered; the vendor prefix
 *       kept only when asked. Broadcast and multicast MACs stay.
 *   <li>Every payload cut after its transport header (after the IP header for anything else, after
 *       the link header for non-IP frames), the frame keeping its original length, as a capture
 *       taken with a short snaplen would. Kept only for the protocols asked for: DNS (names hashed,
 *       answers' addresses anonymised) and HTTP (Host hashed). A kept payload keeps the rest of
 *       what it carried.
 * </ul>
 *
 * <p>One key gives one mapping: the same key anonymises a capture again the same way. What each
 * value became is collected for the mapping that stays with us. Pure: no Spring, no I/O beyond the
 * two streams. Not thread-safe; one per export.
 */
final class PcapAnonymiser {

  /** What to keep: the vendor half of MACs; the payload of these protocols ("dns", "http"). */
  record Options(boolean keepVendorPrefix, Set<String> keepPayload) {
    Options {
      keepPayload = keepPayload == null ? Set.of() : Set.copyOf(keepPayload);
    }
  }

  /** What was rewritten, original → replacement, in the order first seen. */
  record Result(long packets, Map<String, String> addresses, Map<String, String> macs, Map<String, String> labels) {}

  /** A capture this can't rewrite safely: a link type it doesn't read, or not a pcap. */
  static final class UnsupportedCaptureException extends IOException {
    UnsupportedCaptureException(String message) {
      super(message);
    }
  }

  static final Set<String> PROTOCOLS = Set.of("dns", "http");
  private static final Set<Integer> HTTP_PORTS = Set.of(80, 8000, 8008, 8080);
  private static final int DNS_PORT = 53;

  private static final int LINK_ETHERNET = 1;
  private static final int LINK_RAW = 101;
  private static final int LINK_RAW_ALT = 12;
  private static final int LINK_SLL = 113;
  private static final int LINK_SLL2 = 276;

  private final Options options;
  private final CryptoPan cryptoPan;
  private final Mac macHash;
  private final Mac labelHash;
  private final Map<String, String> addresses = new LinkedHashMap<>();
  private final Map<String, String> macs = new LinkedHashMap<>();
  private final Map<String, String> labels = new LinkedHashMap<>();
  private final Map<ByteKey, byte[]> addressCache = new HashMap<>();
  private final Map<ByteKey, byte[]> macCache = new HashMap<>();

  PcapAnonymiser(byte[] key, Options options) {
    this.options = options;
    this.cryptoPan = new CryptoPan(derive(key, "address"));
    this.macHash = hmac(derive(key, "mac"));
    this.labelHash = hmac(derive(key, "name"));
  }

  Result rewrite(InputStream source, OutputStream target) throws IOException {
    DataInputStream in = new DataInputStream(source);
    byte[] header = new byte[24];
    try {
      in.readFully(header);
    } catch (EOFException e) {
      throw new UnsupportedCaptureException("The capture is empty or not a pcap");
    }
    int magic = ByteBuffer.wrap(header, 0, 4).order(ByteOrder.BIG_ENDIAN).getInt();
    ByteOrder order;
    if (magic == 0xa1b2c3d4 || magic == 0xa1b23c4d) order = ByteOrder.BIG_ENDIAN;
    else if (magic == 0xd4c3b2a1 || magic == 0x4d3cb2a1) order = ByteOrder.LITTLE_ENDIAN;
    else throw new UnsupportedCaptureException("Not a classic pcap");
    int linkType = ByteBuffer.wrap(header, 20, 4).order(order).getInt() & 0x0FFFFFFF;
    if (linkType != LINK_ETHERNET && linkType != LINK_RAW && linkType != LINK_RAW_ALT
        && linkType != LINK_SLL && linkType != LINK_SLL2) {
      throw new UnsupportedCaptureException("Link type " + linkType + " isn't supported for anonymising yet");
    }
    target.write(header);

    byte[] record = new byte[16];
    long packets = 0;
    while (true) {
      try {
        in.readFully(record);
      } catch (EOFException e) {
        break;
      }
      ByteBuffer rh = ByteBuffer.wrap(record).order(order);
      int included = rh.getInt(8);
      if (included < 0 || included > 16 * 1024 * 1024) throw new UnsupportedCaptureException("A record is malformed");
      byte[] frame = new byte[included];
      try {
        in.readFully(frame);
      } catch (EOFException e) {
        break; // a capture cut mid-record: keep what was whole
      }
      boolean whole = included == rh.getInt(12);
      int kept = frame(frame, linkType, whole);
      rh.putInt(8, kept);
      target.write(record);
      target.write(frame, 0, kept);
      packets++;
    }
    target.flush();
    return new Result(packets, addresses, macs, labels);
  }

  /** What was replaced so far: by a rewrite, and by the text methods since. */
  Result result() {
    return new Result(0, addresses, macs, labels);
  }

  /** Rewrites the frame in place; returns how many of its bytes to keep. */
  private int frame(byte[] f, int linkType, boolean whole) {
    try {
      return switch (linkType) {
        case LINK_ETHERNET -> ethernet(f, whole);
        case LINK_SLL -> sll(f, whole);
        case LINK_SLL2 -> sll2(f, whole);
        default -> ip(f, 0, whole);
      };
    } catch (IndexOutOfBoundsException e) {
      return 0; // malformed: keep nothing of it, not something half-rewritten
    }
  }

  private int ethernet(byte[] f, boolean whole) {
    if (f.length < 14) return 0;
    mac(f, 0);
    mac(f, 6);
    int off = 12;
    int type = u16(f, off);
    while ((type == 0x8100 || type == 0x88a8) && off + 6 <= f.length) {
      off += 4;
      type = u16(f, off);
    }
    return network(f, type, off + 2, whole);
  }

  private int sll(byte[] f, boolean whole) {
    if (f.length < 16) return 0;
    if (u16(f, 4) == 6) mac(f, 6);
    else Arrays.fill(f, 6, 14, (byte) 0);
    return network(f, u16(f, 14), 16, whole);
  }

  private int sll2(byte[] f, boolean whole) {
    if (f.length < 20) return 0;
    if ((f[11] & 0xFF) == 6) mac(f, 12);
    else Arrays.fill(f, 12, 20, (byte) 0);
    return network(f, u16(f, 0), 20, whole);
  }

  private int network(byte[] f, int etherType, int off, boolean whole) {
    return switch (etherType) {
      case 0x0800, 0x86DD -> ip(f, off, whole);
      case 0x0806 -> arp(f, off);
      default -> Math.min(off, f.length); // LLDP, CDP, STP…: their contents name devices
    };
  }

  private int arp(byte[] f, int off) {
    if (off + 8 > f.length) return Math.min(off, f.length);
    int hlen = f[off + 4] & 0xFF, plen = f[off + 5] & 0xFF;
    int end = off + 8 + 2 * (hlen + plen);
    if (hlen != 6 || plen != 4 || end > f.length) return off + 8;
    int p = off + 8;
    mac(f, p);
    address(f, p + 6, 4);
    mac(f, p + 10);
    address(f, p + 16, 4);
    return end;
  }

  private int ip(byte[] f, int off, boolean whole) {
    if (off >= f.length) return f.length;
    int version = (f[off] & 0xFF) >>> 4;
    if (version == 4) return ipv4(f, off, whole);
    if (version == 6) return ipv6(f, off, whole);
    return off;
  }

  private int ipv4(byte[] f, int off, boolean whole) {
    int ihl = (f[off] & 0x0F) * 4;
    if (ihl < 20 || off + ihl > f.length) return off;
    address(f, off + 12, 4);
    address(f, off + 16, 4);
    // Options can carry addresses (record route, timestamps): dropped by zeroing, length kept.
    if (ihl > 20) Arrays.fill(f, off + 20, off + ihl, (byte) 1); // NOP
    f[off + 10] = 0;
    f[off + 11] = 0;
    int sum = checksum(f, off, ihl, 0);
    f[off + 10] = (byte) (sum >>> 8);
    f[off + 11] = (byte) sum;
    int fragOffset = u16(f, off + 6) & 0x1FFF;
    int end = off + ihl;
    if (fragOffset != 0) return end; // a later fragment: payload with no transport header
    int declared = off + u16(f, off + 2);
    int length = Math.min(f.length, declared);
    // Whole: nothing of the packet was cut at capture (link padding after it doesn't matter).
    return transport(f, f[off + 9] & 0xFF, end, length, off, 4, whole && declared <= f.length);
  }

  private int ipv6(byte[] f, int off, boolean whole) {
    if (off + 40 > f.length) return off;
    address(f, off + 8, 16);
    address(f, off + 24, 16);
    int next = f[off + 6] & 0xFF;
    int p = off + 40;
    while (true) {
      switch (next) {
        case 0, 60 -> { // hop-by-hop, destination options
          if (p + 2 > f.length) return p;
          int len = ((f[p + 1] & 0xFF) + 1) * 8;
          next = f[p] & 0xFF;
          p += len;
        }
        case 44 -> { // fragment
          if (p + 8 > f.length) return p;
          if ((u16(f, p + 2) & 0xFFF8) != 0) return p + 8;
          next = f[p] & 0xFF;
          p += 8;
        }
        default -> {
          // A routing header lists addresses: cut there. Anything else is the transport.
          if (next == 43 || p > f.length) return Math.min(p, f.length);
          int declared = off + 40 + u16(f, off + 4);
          int length = Math.min(f.length, declared);
          return transport(f, next, p, length, off, 6, whole && declared <= f.length);
        }
      }
    }
  }

  /** Cuts after the transport header unless this protocol's payload is kept; fixes checksums. */
  private int transport(byte[] f, int proto, int t, int end, int ipOff, int ipVersion, boolean whole) {
    switch (proto) {
      case 6 -> {
        if (t + 20 > f.length) return t;
        int header = ((f[t + 12] & 0xFF) >>> 4) * 4;
        if (header < 20 || t + header > f.length) return t;
        int sport = u16(f, t), dport = u16(f, t + 2);
        int payload = t + header;
        if (payload < end && keepHttp(sport, dport)) {
          hashHttpHost(f, payload, end);
          if (whole) tcpUdpChecksum(f, 6, t, end, ipOff, ipVersion, t + 16);
          return end;
        }
        if (payload < end && keepDns(sport, dport) && end - payload > 2) {
          if (!dns(f, payload + 2, end)) return payload;
          if (whole) tcpUdpChecksum(f, 6, t, end, ipOff, ipVersion, t + 16);
          return end;
        }
        return payload;
      }
      case 17 -> {
        if (t + 8 > f.length) return t;
        int sport = u16(f, t), dport = u16(f, t + 2);
        int payload = t + 8;
        if (payload < end && keepDns(sport, dport) && dns(f, payload, end)) {
          if (whole) tcpUdpChecksum(f, 17, t, end, ipOff, ipVersion, t + 6);
          else if (ipVersion == 4) zero(f, t + 6);
          return end;
        }
        // Cut: the checksum covered what is gone. Over IPv4, zero means "none"; over IPv6 it must
        // stay, and reads as wrong, as it would for any capture taken with a short snaplen.
        if (ipVersion == 4) zero(f, t + 6);
        return payload;
      }
      case 1, 58 -> {
        // ICMP: the type, code and checksum; errors quote the packet they answer, addresses and all.
        return Math.min(t + 8, f.length);
      }
      default -> {
        return t;
      }
    }
  }

  private boolean keepHttp(int sport, int dport) {
    return options.keepPayload().contains("http") && (HTTP_PORTS.contains(sport) || HTTP_PORTS.contains(dport));
  }

  private boolean keepDns(int sport, int dport) {
    return options.keepPayload().contains("dns") && (sport == DNS_PORT || dport == DNS_PORT);
  }

  // ---- DNS: names hashed label by label, at the same length, so compression pointers still point.

  /** Rewrites a DNS message in place; false when it doesn't parse (then the caller cuts it). */
  private boolean dns(byte[] f, int start, int end) {
    if (start + 12 > end) return false;
    int qd = u16(f, start + 4), an = u16(f, start + 6), ns = u16(f, start + 8), ar = u16(f, start + 10);
    int p = start + 12;
    for (int i = 0; i < qd; i++) {
      p = name(f, p, end);
      if (p < 0 || p + 4 > end) return false;
      p += 4;
    }
    for (int i = 0; i < an + ns + ar; i++) {
      p = name(f, p, end);
      if (p < 0 || p + 10 > end) return false;
      int type = u16(f, p);
      int rdLength = u16(f, p + 8);
      int rd = p + 10;
      if (rd + rdLength > end) return false;
      switch (type) {
        case 1 -> { if (rdLength == 4) address(f, rd, 4); }
        case 28 -> { if (rdLength == 16) address(f, rd, 16); }
        case 2, 5, 12, 39 -> { if (name(f, rd, rd + rdLength) < 0) return false; }
        case 15 -> { if (rdLength < 3 || name(f, rd + 2, rd + rdLength) < 0) return false; }
        case 33 -> { if (rdLength < 7 || name(f, rd + 6, rd + rdLength) < 0) return false; }
        case 6 -> {
          int q = name(f, rd, rd + rdLength);
          if (q < 0 || name(f, q, rd + rdLength) < 0) return false;
        }
        case 41 -> { /* OPT: EDNS parameters, nothing about anyone */ }
        default -> Arrays.fill(f, rd, rd + rdLength, (byte) 0); // TXT and the rest: blanked
      }
      p = rd + rdLength;
    }
    return true;
  }

  /** Hashes the labels of the name at p in place; returns the position after it, or -1. */
  private int name(byte[] f, int p, int end) {
    int labelsSeen = 0;
    while (p < end) {
      int len = f[p] & 0xFF;
      if (len == 0) return p + 1;
      if ((len & 0xC0) == 0xC0) return p + 2 <= end ? p + 2 : -1; // a pointer to a name hashed already
      if ((len & 0xC0) != 0 || p + 1 + len > end || ++labelsSeen > 127) return -1;
      // The top-level domain ("com", "arpa", "local") is kept; a single-label name is a host's own
      // name ("wpad", "fileserver"), so it's hashed like any other label.
      boolean last = p + 1 + len < end && f[p + 1 + len] == 0 && labelsSeen > 1;
      if (!last) label(f, p + 1, len);
      p += 1 + len;
    }
    return -1;
  }

  private void hashHttpHost(byte[] f, int start, int end) {
    String text = new String(f, start, end - start, StandardCharsets.ISO_8859_1);
    String lower = text.toLowerCase(Locale.ROOT);
    int at = 0;
    while (true) {
      int line = lower.indexOf("\r\nhost:", at);
      if (line < 0) return;
      int v = line + 7;
      while (v < text.length() && text.charAt(v) == ' ') v++;
      int stop = text.indexOf("\r\n", v);
      if (stop < 0) stop = text.length();
      String value = text.substring(v, stop);
      if (value.startsWith("[") || value.matches("[0-9.]+(:[0-9]+)?")) {
        // An address, not a name: hashed whole, so no octet of it survives as a "domain".
        int len = value.startsWith("[") ? value.indexOf(']') + 1 : value.indexOf(':') < 0 ? value.length() : value.indexOf(':');
        if (len > 0) label(f, start + v, len);
        at = stop;
        continue;
      }
      int s = v;
      for (int i = v; i <= stop; i++) {
        if (i == stop || text.charAt(i) == '.' || text.charAt(i) == ':') {
          boolean tld = i == stop || text.charAt(i) == ':';
          if (i > s && !(tld && s > v)) label(f, start + s, i - s);
          if (i < stop && text.charAt(i) == ':') break; // the port
          s = i + 1;
        }
      }
      at = stop;
    }
  }

  /** Replaces a label with letters and digits from its keyed hash, same length, same each time. */
  private void label(byte[] f, int p, int len) {
    String original = new String(f, p, len, StandardCharsets.ISO_8859_1).toLowerCase(Locale.ROOT);
    String replaced = labels.get(original);
    if (replaced == null) {
      byte[] h = labelHash.doFinal(original.getBytes(StandardCharsets.ISO_8859_1));
      StringBuilder b = new StringBuilder(len);
      String alphabet = "abcdefghijklmnopqrstuvwxyz0123456789";
      for (int i = 0; i < len; i++) b.append(alphabet.charAt((h[i % h.length] & 0xFF) % alphabet.length()));
      replaced = b.toString();
      labels.put(original, replaced);
    }
    byte[] r = replaced.getBytes(StandardCharsets.ISO_8859_1);
    System.arraycopy(r, 0, f, p, len);
  }

  // ---- addresses and MACs

  /** An address written as text, replaced as it is in the packets; null and non-addresses as given. */
  String addressText(String ip) {
    byte[] b = ip == null ? null : Cidr.addressBytes(ip);
    if (b == null) return ip;
    address(b, 0, b.length);
    return Cidr.formatAddress(b);
  }

  /** A MAC written as text (aa:bb:…), replaced as it is in the packets; anything else as given. */
  String macText(String mac) {
    if (mac == null || !mac.matches("(?i)([0-9a-f]{2}[:-]){5}[0-9a-f]{2}")) return mac;
    byte[] b = new byte[6];
    String[] parts = mac.split("[:-]");
    for (int i = 0; i < 6; i++) b[i] = (byte) Integer.parseInt(parts[i], 16);
    mac(b, 0);
    return macText(b, 0);
  }

  /** A host name, label by label as names are in kept DNS: the top-level domain stays. */
  String nameText(String name) {
    if (name == null || name.isBlank()) return name;
    if (Cidr.addressBytes(name.trim()) != null) return addressText(name.trim());
    byte[] b = name.trim().toLowerCase(Locale.ROOT).getBytes(StandardCharsets.ISO_8859_1);
    String[] labels = new String(b, StandardCharsets.ISO_8859_1).split("\\.", -1);
    int p = 0;
    for (int i = 0; i < labels.length; i++) {
      int len = labels[i].length();
      boolean tld = i == labels.length - 1 && labels.length > 1;
      if (len > 0 && !tld) label(b, p, len);
      p += len + 1;
    }
    return new String(b, StandardCharsets.ISO_8859_1);
  }


  private void address(byte[] f, int p, int len) {
    ByteKey key = new ByteKey(Arrays.copyOfRange(f, p, p + len));
    byte[] replaced = addressCache.get(key);
    if (replaced == null) {
      String original = Cidr.formatAddress(key.bytes());
      if (!IpLocality.isHostAddress(original)) {
        replaced = key.bytes();
      } else {
        replaced = cryptoPan.anonymise(key.bytes());
        if (IpLocality.isLinkLocal(original) && len == 16) System.arraycopy(key.bytes(), 0, replaced, 0, 8);
        addresses.put(original, Cidr.formatAddress(replaced));
      }
      addressCache.put(key, replaced);
    }
    System.arraycopy(replaced, 0, f, p, len);
  }

  private void mac(byte[] f, int p) {
    if ((f[p] & 1) == 1) return; // broadcast and multicast: no one's
    boolean zero = true;
    for (int i = 0; i < 6; i++) zero &= f[p + i] == 0;
    if (zero) return;
    ByteKey key = new ByteKey(Arrays.copyOfRange(f, p, p + 6));
    byte[] replaced = macCache.get(key);
    if (replaced == null) {
      byte[] h = macHash.doFinal(key.bytes());
      replaced = key.bytes().clone();
      if (options.keepVendorPrefix()) {
        System.arraycopy(h, 0, replaced, 3, 3);
      } else {
        System.arraycopy(h, 0, replaced, 0, 6);
        replaced[0] = (byte) ((replaced[0] & 0xFC) | 0x02); // locally administered, unicast
      }
      macCache.put(key, replaced);
      macs.put(macText(key.bytes(), 0), macText(replaced, 0));
    }
    System.arraycopy(replaced, 0, f, p, 6);
  }

  private static String macText(byte[] f, int p) {
    StringBuilder b = new StringBuilder(17);
    for (int i = 0; i < 6; i++) {
      if (i > 0) b.append(':');
      b.append(String.format("%02x", f[p + i] & 0xFF));
    }
    return b.toString();
  }

  // ---- checksums and bytes

  private static void tcpUdpChecksum(byte[] f, int proto, int t, int end, int ipOff, int ipVersion, int at) {
    zero(f, at);
    long sum = 0;
    if (ipVersion == 4) {
      sum += words(f, ipOff + 12, 8);
    } else {
      sum += words(f, ipOff + 8, 32);
    }
    sum += proto + (end - t);
    int c = checksum(f, t, end - t, sum);
    if (proto == 17 && c == 0) c = 0xFFFF;
    f[at] = (byte) (c >>> 8);
    f[at + 1] = (byte) c;
  }

  private static long words(byte[] f, int p, int len) {
    long sum = 0;
    for (int i = 0; i + 1 < len; i += 2) sum += u16(f, p + i);
    if ((len & 1) == 1) sum += (f[p + len - 1] & 0xFF) << 8;
    return sum;
  }

  private static int checksum(byte[] f, int p, int len, long initial) {
    long sum = initial + words(f, p, len);
    while ((sum >>> 16) != 0) sum = (sum & 0xFFFF) + (sum >>> 16);
    return (int) (~sum & 0xFFFF);
  }

  private static void zero(byte[] f, int p) {
    f[p] = 0;
    f[p + 1] = 0;
  }

  private static int u16(byte[] f, int p) {
    return ((f[p] & 0xFF) << 8) | (f[p + 1] & 0xFF);
  }

  private static byte[] derive(byte[] key, String purpose) {
    return hmac(key).doFinal(purpose.getBytes(StandardCharsets.US_ASCII));
  }

  private static Mac hmac(byte[] key) {
    try {
      Mac m = Mac.getInstance("HmacSHA256");
      m.init(new SecretKeySpec(key, "HmacSHA256"));
      return m;
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException("HMAC-SHA256 is unavailable", e);
    }
  }

  private record ByteKey(byte[] bytes) {
    @Override
    public boolean equals(Object o) {
      return o instanceof ByteKey k && Arrays.equals(bytes, k.bytes);
    }

    @Override
    public int hashCode() {
      return Arrays.hashCode(bytes);
    }
  }
}
