package com.tracepcap.common.net;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;
import java.util.Arrays;
import java.util.Optional;

/**
 * An IP address (IPv4 or IPv6), so what you can ask of one is in autocomplete (#1342).
 *
 * <p>An address passed around as a {@code String} offers nothing, so each new caller wrote its own
 * "is this local" or "is this a host" helper, and five of them came to disagree (#694, #1338). This
 * type answers those questions by asking their owners ({@link IpLocality}, {@link LocalityRules},
 * {@link Cidr}, {@link CidrBlock}); it defines none of them itself.
 *
 * <p>Use it in new SPI records and contributors. JPA entities and DTOs keep {@code String}: that's
 * what's stored and sent. Converting at the seam is {@link #parse} one way and {@link #text()} the
 * other.
 *
 * <p><b>{@link #text()} is canonical, not what was stored.</b> Two spellings of one address are one
 * value: {@code FD00:0::1} is {@code fd00::1}, and an IPv4-mapped {@code ::ffff:10.0.0.1} is
 * {@code 10.0.0.1}, as {@code InetAddress} reads it. So don't look rows up with {@code text()}
 * against a column that holds raw tshark strings; use the row's own string for that.
 *
 * <p>A zone id is part of the value: {@code fe80::1%eth0} and {@code fe80::1%eth1} are two
 * machines on two links (#1357).
 *
 * <p>Serialises to JSON as its text, and reads back from any spelling.
 */
public final class IpAddress implements Comparable<IpAddress> {

  private final String text;
  private final byte[] bytes;

  private IpAddress(String text, byte[] bytes) {
    this.text = text;
    this.bytes = bytes;
  }

  /** The address an address literal names, or empty for anything else (a name, a MAC, a CIDR). */
  public static Optional<IpAddress> parse(String raw) {
    byte[] b = Cidr.addressBytes(raw);
    if (b == null) return Optional.empty();
    String a = raw.trim();
    int zone = a.indexOf('%');
    String text = Cidr.formatAddress(b) + (zone >= 0 && b.length == 16 ? a.substring(zone) : "");
    return Optional.of(new IpAddress(text, b));
  }

  /** The address an address literal names; throws {@link IllegalArgumentException} for anything else. */
  @JsonCreator
  public static IpAddress of(String raw) {
    return parse(raw).orElseThrow(() -> new IllegalArgumentException("Not an IP address: " + raw));
  }

  /** IPv4 dotted, or IPv6 in RFC 5952 form ({@code fd00::1}), with its zone id if it had one. */
  @JsonValue
  public String text() {
    return text;
  }

  /** IPv6 (16 bytes), not IPv4. An IPv4-mapped address reads as IPv4. */
  public boolean isIpv6() {
    return bytes.length == 16;
  }

  /** Inside the network, by these rules: the operator's ranges first, then the RFC ones. */
  public boolean isLocal(LocalityRules rules) {
    return rules.isLocal(text);
  }

  /**
   * One machine: not unspecified, broadcast, multicast or reserved ({@code 224.0.0.0/3} and up).
   * See {@link IpLocality#isHostAddress}.
   */
  public boolean isHost() {
    return IpLocality.isHostAddress(text);
  }

  /** {@code 0.0.0.0} or {@code ::}. See {@link IpLocality#isUnspecified}. */
  public boolean isUnspecified() {
    return IpLocality.isUnspecified(text);
  }

  /** {@code 169.254.0.0/16} or {@code fe80::/10}. See {@link IpLocality#isLinkLocal}. */
  public boolean isLinkLocal() {
    return IpLocality.isLinkLocal(text);
  }

  /** {@code 127.0.0.0/8} or {@code ::1}. See {@link IpLocality#isLoopback}. */
  public boolean isLoopback() {
    return IpLocality.isLoopback(text);
  }

  /** Inside {@code block}. */
  public boolean isIn(CidrBlock block) {
    return block.contains(bytes);
  }

  /** The address's bytes: 4 for IPv4, 16 for IPv6. A copy. */
  public byte[] bytes() {
    return bytes.clone();
  }

  /**
   * In order of value, IPv4 before IPv6, as {@link Cidr#ADDRESS_ORDER} sorts; then by zone. From
   * the bytes it already holds, so sorting a scan capture's addresses parses nothing.
   */
  @Override
  public int compareTo(IpAddress other) {
    if (bytes.length != other.bytes.length) return Integer.compare(bytes.length, other.bytes.length);
    int c = Arrays.compareUnsigned(bytes, other.bytes);
    return c != 0 ? c : text.compareTo(other.text);
  }

  @Override
  public boolean equals(Object o) {
    return o instanceof IpAddress other && text.equals(other.text);
  }

  @Override
  public int hashCode() {
    return text.hashCode();
  }

  @Override
  public String toString() {
    return text;
  }
}
