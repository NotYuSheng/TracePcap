package com.tracepcap.monitor.dto;

import java.util.List;
import java.util.UUID;
import lombok.Builder;
import lombok.Value;

/**
 * One device across a network's snapshots (#918 slice 4), recognised by its MAC: what it is, the
 * addresses it used, which snapshots it was seen in, its label, and anything irregular about it.
 */
@Value
@Builder(toBuilder = true)
public class NetworkDeviceDto {
  /** The MAC it was last seen with. */
  String mac;
  /** Every MAC it was seen with: more than one when an analyst linked them as one device. */
  List<String> macs;
  /**
   * Its hostname in the latest snapshot it was seen in; else the name it gave itself in an earlier
   * one (see {@link #carriedName}); else its address there.
   */
  String name;
  /**
   * Set when {@link #name} wasn't seen in the latest snapshot but carried from an earlier one by
   * MAC (#1464): where it came from, and what could make it wrong for this device.
   */
  CarriedName carriedName;
  String deviceType;
  String vendor;
  /** HARDWARE, PRIVATE (the device made the MAC up), VIRTUAL_MACHINE or CONTAINER. */
  String macKind;
  /** The analyst's label on it in the latest snapshot that has one. */
  String label;
  List<Address> addresses;
  /**
   * Every name it was seen under, oldest first (#648): a device renamed, or one whose MACs an
   * analyst linked, has several. Its current one is {@link #name}.
   */
  List<Hostname> hostnames;
  /** The files (snapshots) it was seen in, in snapshot order. */
  List<UUID> seenInFileIds;
  /** Where to open it: the latest snapshot it was seen in, and its key there (ip, or ip@start). */
  UUID lastFileId;
  String lastKey;
  List<Flag> flags;
  /** The analyst's same / not-the-same decisions about its MACs. */
  List<Link> links;

  /**
   * A name it was seen under, from the first to the last snapshot it had it in (1 = the first);
   * {@code source} is how it got it then (dhcp, dns, mdns, …).
   */
  @Value
  @Builder
  public static class Hostname {
    String name;
    String source;
    int firstSnapshot;
    int lastSnapshot;
  }

  /** An address it used, from the first to the last snapshot it used it in (1 = the first snapshot). */
  @Value
  @Builder
  public static class Address {
    String ip;
    int firstSnapshot;
    int lastSnapshot;
    /**
     * How the device was seen holding it (#1681), strongest first: {@code dhcp} (a DHCP server
     * leased it to this MAC), {@code arp} (the device claimed it in ARP, or IPv6 neighbour discovery), {@code traffic} (only
     * frames from the address carried this MAC, which a router's MAC does for hosts beyond it).
     */
    java.util.List<String> seenBy;
  }

  /**
   * A self-announced name carried forward by MAC (#1464).
   *
   * @param source how the device named itself then: dhcp, mdns, llmnr, nbns or ntlm
   * @param snapshot the snapshot it named itself in (1 = the first), and {@code fileId} its capture
   * @param mac the MAC it was carried by
   * @param randomisedMac the MAC is locally administered: phones and laptops make one up per
   *     network or per day, so the name may not follow the device
   * @param sharedMac the MAC was behind more than one address in the latest snapshot (a dock, a VM
   *     host, a failover pair): the name may belong to another of them
   */
  @Value
  @Builder
  public static class CarriedName {
    String source;
    int snapshot;
    UUID fileId;
    java.time.LocalDateTime capturedAt;
    String mac;
    boolean randomisedMac;
    boolean sharedMac;
  }

  /** An analyst's decision about two MACs: {@code decision} is same or not_same. */
  @Value
  @Builder
  public static class Link {
    Long id;
    String macA;
    String macB;
    String decision;
    String reason;
    String actor;
    java.time.LocalDateTime createdAt;
  }

  /** An irregularity: high (likely two machines), medium (worth knowing) or info. */
  @Value
  @Builder
  public static class Flag {
    String kind;
    String severity;
    String text;
  }
}
