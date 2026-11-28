package com.tracepcap.common.net;

import java.util.Objects;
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
 * @param text the address as it's written: IPv4 dotted, IPv6 in RFC 5952 form ({@code fd00::1}),
 *     so two spellings of one address are one value
 */
public record IpAddress(String text) implements Comparable<IpAddress> {

  /** Only through {@link #of} or {@link #parse}, which write it in canonical form. */
  public IpAddress {
    Objects.requireNonNull(text, "text");
    byte[] b = Cidr.addressBytes(text);
    if (b == null) throw new IllegalArgumentException("Not an IP address: " + text);
    if (!Cidr.formatAddress(b).equals(text)) {
      throw new IllegalArgumentException(
          "Not in canonical form: " + text + " (use IpAddress.of, which writes " + Cidr.formatAddress(b) + ")");
    }
  }

  /** The address an address literal names, or empty for anything else (a name, a MAC, a CIDR). */
  public static Optional<IpAddress> parse(String raw) {
    byte[] b = Cidr.addressBytes(raw);
    return b == null ? Optional.empty() : Optional.of(new IpAddress(Cidr.formatAddress(b)));
  }

  /** The address an address literal names; throws {@link IllegalArgumentException} for anything else. */
  public static IpAddress of(String raw) {
    return parse(raw).orElseThrow(() -> new IllegalArgumentException("Not an IP address: " + raw));
  }

  /** IPv6 (16 bytes), not IPv4. An IPv4-mapped address reads as IPv4. */
  public boolean isIpv6() {
    return text.indexOf(':') >= 0;
  }

  /** Inside the network, by these rules: the operator's ranges first, then the RFC ones. */
  public boolean isLocal(LocalityRules rules) {
    return rules.isLocal(text);
  }

  /** One machine: not unspecified, broadcast or multicast. See {@link IpLocality#isHostAddress}. */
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
    return block.contains(text);
  }

  /** The address's bytes: 4 for IPv4, 16 for IPv6. A copy. */
  public byte[] bytes() {
    return Cidr.addressBytes(text);
  }

  /** In order of value, IPv4 before IPv6, as {@link Cidr#ADDRESS_ORDER} sorts. */
  @Override
  public int compareTo(IpAddress other) {
    return Cidr.ADDRESS_ORDER.compare(text, other.text);
  }

  @Override
  public String toString() {
    return text;
  }
}
