package com.tracepcap.analysis.service;

import com.tracepcap.common.net.FlowKey;
import com.tracepcap.common.time.ServerTime;
import com.tracepcap.analysis.entity.PacketEntity;
import com.tracepcap.common.TsharkHexUtil;
import com.tracepcap.common.net.IpLocality;
import com.tracepcap.common.net.TsharkFields;
import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.time.LocalDateTime;
import java.util.Set;
import java.util.*;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

/** Service for parsing PCAP/pcapng files using tshark. */
@Slf4j
@Service
public class PcapParserService {

  /**
   * Ceiling on distinct conversations held in memory for one parse (#779).
   *
   * <p>Streaming (see {@link ParseSink}) made a capture's packets bounded-memory — they are
   * flushed to the database and never accumulate. {@code conversationMap} is not: every distinct
   * 5-tuple gets one small {@link ConversationInfo}, held for the entire parse and released only
   * at the very end. Normal traffic has far fewer distinct conversations than packets, so this
   * rarely matters — but nothing stops a capture from being mostly distinct 5-tuples (a port scan,
   * a SYN flood with spoofed sources, a scan of the whole internet), and that shape reintroduces an
   * unbounded parse-time allocation, just a different one than the packet list this class used to
   * hold.
   *
   * <p>Deliberately not derived from {@code APP_MEMORY_MB} the way the upload cap is: unlike
   * bytes-per-packet, there is no honest fixed cost-per-conversation to build a ratio from — it
   * depends on how many of its enrichment fields end up populated, which happens after this class
   * is done. This is a coarse, configurable backstop against a pathological shape of input, not a
   * calibrated heap-fit calculation; operators who need it lower (a smaller deployment) or higher
   * (verified their traffic is legitimately this scan-shaped) can override it.
   */
  @Value("${app.max-conversations-per-analysis:2000000}")
  private int maxConversations;

  public PcapAnalysisResult analyzePcapFile(File pcapFile, ParseSink sink) {
    log.info("Starting PCAP analysis for file: {}", pcapFile.getName());

    PcapAnalysisResult result = new PcapAnalysisResult();
    result.setProtocolCounts(new HashMap<>());
    result.setProtocolBytes(new HashMap<>());
    result.setConversations(new ArrayList<>());
    // First-seen TTL and MAC per source IP (used for device classification)
    Map<String, Integer> hostTtls = new HashMap<>();
    // Every TTL seen per source IP (#918 item 1c): differing TTL families on one IP suggest two machines.
    Map<String, java.util.TreeSet<Integer>> hostTtlObservations = new HashMap<>();
    // Every Ethernet source MAC seen per source IP, in order. Turned into one MAC per IP after the
    // parse (attributeMacs), once we know which MACs are routers fronting many IPs (#918).
    Map<String, LinkedHashSet<String>> ethMacsByIp = new HashMap<>();
    // All distinct source MACs seen per IP. Usually one; more than one within a single capture is
    // the tell for two devices sharing an IP (overlapping networks / ARP conflict) — #461.
    Map<String, LinkedHashSet<String>> hostMacObservations = new HashMap<>();
    // When each ARP claim (ip, mac) was first and last seen (#918 item 3): [first, last].
    Map<String, Map<String, LocalDateTime[]>> arpClaimWindows = new HashMap<>();
    // IPv6 link-local NDP claims (#1357): they attribute a MAC, but aren't conflicts (see ndClaim).
    Map<String, LinkedHashSet<String>> linkLocalClaims = new HashMap<>();
    Map<String, Map<String, TtlWindow>> hostTtlWindows = new HashMap<>();

    Map<String, ConversationInfo> conversationMap = new HashMap<>();
    // Discarded with the parse; see pooled().
    Map<String, String> stringPool = new HashMap<>();

    // Fields: epoch | len | ipv4.src | ipv4.dst | ipv6.src | ipv6.dst |
    //         tcp.sport | tcp.dport | udp.sport | udp.dport | protocol | info |
    //         tcp.payload | udp.payload | ip.ttl | eth.src |
    //         arp.src.proto_ipv4 | arp.dst.proto_ipv4 | eth.dst | arp.src.hw_mac |
    //         frame.number
    ProcessBuilder pb =
        new ProcessBuilder(
            "tshark",
            "-r",
            pcapFile.getAbsolutePath(),
            "-T",
            "fields",
            "-E",
            "separator=|",
            "-e",
            "frame.time_epoch",
            "-e",
            "frame.len",
            "-e",
            "ip.src",
            "-e",
            "ip.dst",
            "-e",
            "ipv6.src",
            "-e",
            "ipv6.dst",
            "-e",
            "tcp.srcport",
            "-e",
            "tcp.dstport",
            "-e",
            "udp.srcport",
            "-e",
            "udp.dstport",
            "-e",
            "_ws.col.Protocol",
            "-e",
            "_ws.col.Info",
            "-e",
            "tcp.payload",
            "-e",
            "udp.payload",
            "-e",
            "ip.ttl",
            "-e",
            "eth.src",
            "-e",
            "arp.src.proto_ipv4",
            "-e",
            "arp.dst.proto_ipv4",
            "-e",
            "eth.dst",
            "-e",
            "arp.src.hw_mac",
            "-e",
            "frame.number",
            // Every field emitted AFTER _ws.col.Info is read from the END of the parsed row, not by
            // fixed index — see the parse loop. That is mandatory, not just convenient: _ws.col.Info
            // is free text that can contain the '|' separator, and a '|' there shifts every following
            // fixed index (once corrupted packet numbers, #496; later put payload hex into the ARP-IP
            // slot and overflowed a varchar(45) column, #550). Anything appended here stays safe as
            // long as it goes after Info and the TAIL count in the parse loop is kept in sync.
            "-e",
            "tcp.flags.syn",
            "-e",
            "tcp.flags.ack",
            "-e",
            "tcp.flags.reset",
            // IPv6 Neighbor Discovery: who owns an IPv6 address, as ARP says it for IPv4 (#1357).
            "-e",
            "icmpv6.type",
            "-e",
            "icmpv6.nd.na.target_address",
            "-e",
            "icmpv6.nd.na.flag.o",
            "-e",
            "icmpv6.opt.src_linkaddr",
            "-e",
            "icmpv6.opt.target_linkaddr");
    pb.redirectErrorStream(false);

    // `packetNumber` counts parsed packets (used for packetCount); each packet's stored number is
    // the real tshark frame.number (read tail-relative in the parse loop) so other passes can locate
    // a packet by it.
    long packetNumber = 0;
    try {
      Process process = pb.start();

      // Drain stderr in a background thread so it doesn't block stdout
      StringBuffer stderrBuf = new StringBuffer();
      Thread stderrThread =
          new Thread(
              () -> {
                try (BufferedReader err =
                    new BufferedReader(
                        new InputStreamReader(
                            process.getErrorStream(), java.nio.charset.StandardCharsets.UTF_8))) {
                  String l;
                  while ((l = err.readLine()) != null) {
                    if (stderrBuf.length() < 10_000) stderrBuf.append(l).append('\n');
                  }
                } catch (Exception e) {
                  log.warn("Failed to drain tshark stderr", e);
                }
              });
      stderrThread.setDaemon(true);
      stderrThread.start();

      try (BufferedReader reader =
          new BufferedReader(new InputStreamReader(process.getInputStream()))) {
        String line;
        while ((line = reader.readLine()) != null) {
          if (line.isEmpty()) continue;
          String[] f = line.split("\\|", -1);
          if (f.length < 11) continue;

          packetNumber++;
          double epochSec = f[0].isEmpty() ? 0 : Double.parseDouble(f[0]);
          int packetSize = f[1].isEmpty() ? 0 : Integer.parseInt(f[1]);

          // Prefer IPv4, fall back to IPv6.
          // tshark may return comma-separated values for tunneled/multi-layer packets — take first.
          String srcIp = firstValue(f[2].isEmpty() ? (f[4].isEmpty() ? null : f[4]) : f[2]);
          String dstIp = firstValue(f[3].isEmpty() ? (f[5].isEmpty() ? null : f[5]) : f[3]);
          // Truncate to varchar(45) limit
          if (srcIp != null && srcIp.length() > 45) srcIp = srcIp.substring(0, 45);
          if (dstIp != null && dstIp.length() > 45) dstIp = dstIp.substring(0, 45);

          String tcpSport = firstValue(f[6]);
          String tcpDport = firstValue(f[7]);
          String udpSport = firstValue(f[8]);
          String udpDport = firstValue(f[9]);
          String protocolRaw = f[10].isEmpty() ? "OTHER" : firstValue(f[10]).toUpperCase();
          String protocol = protocolRaw.length() > 20 ? protocolRaw.substring(0, 20) : protocolRaw;
          // Everything from _ws.col.Info (index 11) onward is read RELATIVE TO THE END of the row,
          // never by fixed index. _ws.col.Info is free text that can contain the '|' separator (FTP
          // passive-mode "(|||50076", multi-line SMTP/SIP/LDAP messages, ...). A '|' there splits
          // Info into extra columns and shifts every field after it. The post-Info fields are all
          // structured and fixed in count (TAIL of them), so anchoring them to the tail keeps them
          // aligned no matter how many '|' Info contains. Before this, a shifted tcp.payload hex
          // string landed in the arp.src.proto_ipv4 slot and overflowed ip_mac_observations.ip
          // (varchar(45)), aborting the whole analysis transaction. (#550)
          //
          // Tail layout, from the end: tcp.payload, udp.payload, ip.ttl, eth.src,
          // arp.src.proto_ipv4, arp.dst.proto_ipv4, eth.dst, arp.src.hw_mac, frame.number,
          // tcp.flags.syn, tcp.flags.ack, tcp.flags.reset, icmpv6.type, icmpv6.nd.na.target_address,
          // icmpv6.nd.na.flag.o, icmpv6.opt.src_linkaddr, icmpv6.opt.target_linkaddr.
          final int TAIL = 17; // structured fields emitted after _ws.col.Info
          final int n = f.length;
          // 11 head fields + Info (>=1 column) + TAIL fields. A shorter row is malformed/truncated;
          // treat its post-Info fields as absent rather than risk reading a head field as a tail one.
          boolean aligned = n >= 11 + 1 + TAIL;

          // Info spans the columns between the head and the tail. Almost always it is a single column
          // (f[11]) — it only spans several when its text contained the '|' separator, which we then
          // rejoin. Fast-path the single-column case so the per-packet hot path allocates no
          // StringBuilder for the vast majority of rows.
          final int infoEnd = n - TAIL - 1; // last Info column, when aligned
          String info = protocol;
          if (aligned && infoEnd == 11) {
            if (!f[11].isEmpty()) info = f[11];
          } else if (aligned) {
            StringBuilder sb = new StringBuilder();
            for (int i = 11; i <= infoEnd; i++) {
              if (i > 11) sb.append('|');
              sb.append(f[i]);
            }
            if (sb.length() > 0) info = sb.toString();
          } else if (f.length > 11 && !f[11].isEmpty()) {
            info = f[11];
          }

          String tcpPayloadField = aligned ? f[n - 17] : "";
          String udpPayloadField = aligned ? f[n - 16] : "";

          // First-seen TTL for the source IP — best-effort, may be absent.
          Integer ttl = null;
          if (aligned && !f[n - 15].isEmpty()) {
            try {
              ttl = Integer.parseInt(firstValue(f[n - 15]));
            } catch (NumberFormatException ignored) {
            }
          }
          String srcMac = aligned && !f[n - 14].isEmpty() ? firstValue(f[n - 14]).toLowerCase() : null;

          // Layer-2 address fallback for non-IP protocols (ARP, STP, LLDP, CDP, etc.).
          // For ARP: use the embedded protocol (IP) addresses from the ARP payload.
          // For other pure L2 frames: use Ethernet MAC addresses as node identifiers.
          String arpSrcIp = aligned && !f[n - 13].isEmpty() ? firstValue(f[n - 13]) : null;
          String arpDstIp = aligned && !f[n - 12].isEmpty() ? firstValue(f[n - 12]) : null;
          String dstMac = aligned && !f[n - 11].isEmpty() ? firstValue(f[n - 11]).toLowerCase() : null;
          // ARP sender hardware address — the "I own this IP at this MAC" claim.
          String arpSrcMac = aligned && !f[n - 10].isEmpty() ? firstValue(f[n - 10]).toLowerCase() : null;
          // Belt-and-suspenders: these embedded IPs can become a node id and persist to a
          // varchar(45) column (e.g. ip_mac_observations.ip), so cap them like srcIp/dstIp above.
          if (arpSrcIp != null && arpSrcIp.length() > 45) arpSrcIp = arpSrcIp.substring(0, 45);
          if (arpDstIp != null && arpDstIp.length() > 45) arpDstIp = arpDstIp.substring(0, 45);
          // IPv6 Neighbor Discovery (#1357), read before srcIp falls back to a MAC below.
          // The outer ICMPv6 message's type: an ICMPv6 error quotes the packet it answers, and tshark
          // dissects the quoted NDP options too, which belong to the quoted sender, not this one.
          String ndType = aligned ? firstValue(f[n - 5]) : null;
          boolean ndSolicitOrAdvert = "133".equals(ndType) || "134".equals(ndType) || "135".equals(ndType);
          boolean ndNeighborAdvert = "136".equals(ndType);
          String ndTarget = aligned && !f[n - 4].isEmpty() ? firstValue(f[n - 4]) : null;
          boolean ndOverride = aligned && TsharkFields.isTrue(f[n - 3]);
          String ndSrcMac = aligned && !f[n - 2].isEmpty() ? firstValue(f[n - 2]).toLowerCase() : null;
          String ndTargetMac = aligned && !f[n - 1].isEmpty() ? firstValue(f[n - 1]).toLowerCase() : null;
          String ndSrcIp = srcIp != null && srcIp.indexOf(':') >= 0 ? srcIp : null; // IPv6 only
          if (srcIp == null) srcIp = (arpSrcIp != null) ? arpSrcIp : srcMac;
          if (dstIp == null) dstIp = (arpDstIp != null) ? arpDstIp : dstMac;

          LocalDateTime timestamp = ServerTime.ofEpochSeconds(epochSec);

          if (result.getStartTime() == null || timestamp.isBefore(result.getStartTime())) {
            result.setStartTime(timestamp);
          }
          if (result.getEndTime() == null || timestamp.isAfter(result.getEndTime())) {
            result.setEndTime(timestamp);
          }

          result.setTotalBytes(result.getTotalBytes() + packetSize);
          incrementProtocolCount(result, protocol, packetSize);

          // Record first-seen TTL and MAC for source IP
          if (srcIp != null) {
            if (ttl != null) {
              hostTtls.putIfAbsent(srcIp, ttl);
              java.util.TreeSet<Integer> seen = hostTtlObservations.computeIfAbsent(srcIp, k -> new java.util.TreeSet<>());
              if (seen.size() < 16) seen.add(ttl); // a handful is enough to see a conflict
              // When each TTL was sent (#918 slice 2), so a device holding the address part of the
              // time gets its own TTL. Capped like the observations above.
              // Per TTL and sending MAC (#462), so two machines on one address on two networks
              // each get their own.
              Map<String, TtlWindow> byTtl = hostTtlWindows.computeIfAbsent(srcIp, k -> new HashMap<>());
              String twKey = ttl + "|" + (srcMac == null ? "" : srcMac);
              TtlWindow tw = byTtl.get(twKey);
              if (tw == null && byTtl.size() < 16) byTtl.put(twKey, tw = new TtlWindow(timestamp, ttl, srcMac));
              if (tw != null) tw.see(timestamp);
            }
            if (srcMac != null) ethMacsByIp.computeIfAbsent(srcIp, k -> new LinkedHashSet<>()).add(srcMac);
          }

          // Overlap detection (#461): record the IP↔MAC ownership claim from ARP
          // (arp.src.proto_ipv4 ↔ arp.src.hw_mac) — NOT the IP-layer eth.src. A routed host's
          // IP packets carry the gateway's MAC as eth.src, so keying off eth.src would falsely flag
          // every off-subnet server as "two MACs". ARP is the authoritative "who owns this IP"
          // statement, so two distinct hw_macs claiming one IP is a genuine same-segment conflict.
          if (arpSrcIp != null && arpSrcMac != null) {
            recordClaim(hostMacObservations, arpClaimWindows, arpSrcIp, arpSrcMac, timestamp);
          }
          // The same statement for IPv6, from Neighbor Discovery (#1357). An IPv6 host holds several
          // addresses (link-local, SLAAC, temporary) on one MAC and never ARPs, so without these its
          // MAC fronted three unclaimed IPs and read as a router: the host got no MAC at all.
          //  - A source link-layer address option (NS, RS, RA): "the sender's address is at this MAC".
          //    Not from :: (a duplicate-address probe owns nothing yet).
          //  - An NA's target link-layer address with the override flag set: "the target is at this
          //    MAC". Override clear is a proxy or anycast answer, not ownership.
          //  - A link-local address (fe80::/10) is unique on its link only: two VLANs' gateways both
          //    at fe80::1 on a trunk capture are not a conflict. It gives its host a MAC but is not
          //    a conflict claim (linkLocalClaims, not hostMacObservations).
          if (ndSolicitOrAdvert && ndSrcMac != null && ndSrcIp != null && !IpLocality.isUnspecified(ndSrcIp)) {
            ndClaim(ndSrcIp, ndSrcMac, timestamp, hostMacObservations, arpClaimWindows, linkLocalClaims);
          }
          if (ndNeighborAdvert && ndOverride && ndTarget != null && ndTargetMac != null && ndTarget.length() <= 45) {
            ndClaim(ndTarget, ndTargetMac, timestamp, hostMacObservations, arpClaimWindows, linkLocalClaims);
          }

          // Track conversations for IP traffic
          if (srcIp != null && dstIp != null) {
            Integer srcPort = null;
            Integer dstPort = null;

            if (!tcpSport.isEmpty()) {
              srcPort = Integer.parseInt(tcpSport);
              dstPort = Integer.parseInt(tcpDport);
            } else if (!udpSport.isEmpty()) {
              srcPort = Integer.parseInt(udpSport);
              dstPort = Integer.parseInt(udpDport);
            }

            final String fSrcIp = srcIp, fDstIp = dstIp;
            final Integer fSrcPort = srcPort, fDstPort = dstPort;
            final String fProtocol = protocol;
            final LocalDateTime fTs = timestamp;

            // Keyed on the transport, not Wireshark's per-packet label: one TCP connection carries
            // "TCP" (handshake), "TLSv1.2" (records) and more, and keying on the label split it into
            // a row per label (45-53% of rows on real captures were such pieces, a regression from
            // the move to tshark in #120). The row shows the most specific label it saw instead.
            String transport = transportOf(tcpSport, udpSport, protocol);
            String convKey = FlowKey.canonicalFlowKey(srcIp, srcPort, dstIp, dstPort, transport);
            // A client with no address yet (a DHCP request from 0.0.0.0) is told apart only by its
            // MAC. Without it in the key, every such client merged into one conversation credited
            // to whichever MAC came first, so the map drew one "0.0.0.0" device for all of them.
            if (srcMac != null && IpLocality.isUnspecified(srcIp)) convKey += "|" + srcMac;
            if (!conversationMap.containsKey(convKey) && conversationMap.size() >= maxConversations) {
              throw new RuntimeException(
                  "Capture exceeds "
                      + maxConversations
                      + " distinct conversations in a single analysis — this deployment's memory"
                      + " budget cannot hold that many conversation records for one parse."
                      + " Increase app.max-conversations-per-analysis if this traffic is"
                      + " legitimately this scan-shaped, or split the capture.");
            }
            ConversationInfo conv =
                conversationMap.computeIfAbsent(
                    convKey,
                    k -> {
                      ConversationInfo c = new ConversationInfo();
                      c.setSrcIp(fSrcIp);
                      c.setSrcPort(fSrcPort);
                      c.setDstIp(fDstIp);
                      c.setDstPort(fDstPort);
                      c.setProtocol(fProtocol);
                      c.setTransport(transport);
                      c.setStartTime(fTs);
                      c.setEndTime(fTs);
                      c.setPacketCount(0L);
                      c.setTotalBytes(0L);
                      // Persisted immediately (#779): the conversation row exists in the database
                      // from the moment it is first seen, so its packets can stream to the database
                      // as they are parsed instead of waiting in heap for a later stage to insert
                      // them. Only the aggregates below (packetCount, totalBytes, endTime) and the
                      // stage-4 enrichment fields are still finalised after the parse.
                      c.setEntityId(
                          sink.conversationStarted(
                              new ConversationStub(
                                  fSrcIp, fSrcPort, fDstIp, fDstPort, fProtocol, fTs)));
                      return c;
                    });
            conv.setPacketCount(conv.getPacketCount() + 1);
            // "TCP" on the opening SYN, "TLSv1.2" once the handshake starts: show the specific one.
            if (isBareTransport(conv.getProtocol()) && !isBareTransport(fProtocol)) conv.setProtocol(fProtocol);
            conv.setTotalBytes(conv.getTotalBytes() + packetSize);
            // Which way the bytes went: a download and an upload of the same size are different
            // findings ("sent 6 MB" was written for a 6 MB file the host received).
            if (fSrcIp.equals(conv.getSrcIp()) && java.util.Objects.equals(fSrcPort, conv.getSrcPort())) {
              conv.setBytesSrcToDst(conv.getBytesSrcToDst() + packetSize);
              conv.setPacketsSrcToDst(conv.getPacketsSrcToDst() + 1);
            } else {
              conv.setBytesDstToSrc(conv.getBytesDstToSrc() + packetSize);
              conv.setPacketsDstToSrc(conv.getPacketsDstToSrc() + 1);
            }
            // Each side's MAC (#462): the first eth.src seen from it. A local host's own MAC, or for
            // traffic from outside the site's router MAC, which says which network it was on.
            if (srcMac != null) {
              if (fSrcIp.equals(conv.getSrcIp()) && conv.getSrcMac() == null) conv.setSrcMac(srcMac);
              else if (fSrcIp.equals(conv.getDstIp()) && conv.getDstMac() == null) conv.setDstMac(srcMac);
            }
            if (timestamp.isAfter(conv.getEndTime())) conv.setEndTime(timestamp);

            // Who opened this connection (#496). SYN without ACK is the opening packet; SYN+ACK is
            // the answer to it, so the ACK bit is what tells the two apart. The first one wins: a
            // retransmitted SYN must not flip the initiator, and it cannot legitimately change.
            //
            // Absent for UDP/ICMP/ARP, and for TCP flows the capture joined mid-stream. That stays
            // null. Falling back to "lower port wins" is exactly the guess this replaces — a server
            // on :4434 is a server, whatever its port number says.
            // SYN without ACK: tcp.flags.syn / .ack / .reset, read from the end of the row (see the tail
            // layout above) so an Info-column '|' can't shift them. Only on an aligned row.
            boolean syn = aligned && TsharkFields.isTrue(f[n - 8]);
            boolean ack = aligned && TsharkFields.isTrue(f[n - 7]);
            boolean rst = aligned && TsharkFields.isTrue(f[n - 6]);
            if (conv.getInitiatorIp() == null && syn && !ack) {
              conv.setInitiatorIp(fSrcIp);
              conv.setInitiatorPort(fSrcPort);
            }
            // How the connection went (#1233), from the handshake. Only TCP has one.
            if (!tcpSport.isEmpty()) conv.observeTcp(fSrcIp, fSrcPort, syn, ack, rst);

            // Extract payload hex from tcp.payload / udp.payload (both read tail-relative above, for
            // the same reason as the other post-Info fields — a '|' in Info must not shift them).
            // tshark outputs byte arrays as colon-separated hex pairs (e.g. "48:54:54:50").
            String tsharkPayload = null;
            if (!tcpPayloadField.isEmpty()) {
              tsharkPayload = tcpPayloadField; // tcp.payload
            } else if (!udpPayloadField.isEmpty()) {
              tsharkPayload = udpPayloadField; // udp.payload
            }
            String payloadHex = TsharkHexUtil.toHex(tsharkPayload, PacketEntity.PAYLOAD_BYTE_LIMIT);
            // frame.number, read from the END (see the tail layout above), not by fixed index: a '|'
            // inside Info would shift every fixed index, and each field appended to the tail moves it
            // further from the last slot. Only on an aligned row.
            long frameNumber = packetNumber;
            String rawFrame = aligned ? f[n - 9] : null;
            if (rawFrame != null && !rawFrame.isEmpty()) {
              try {
                frameNumber = Long.parseLong(rawFrame.trim());
              } catch (NumberFormatException ignored) {
                // keep counter fallback
              }
            }
            // Handed to the sink immediately rather than appended to an in-memory list (#779): a
            // capture's packets are the bulk of what OOM'd the parser, and nothing downstream reads
            // them back off ConversationInfo — see ConversationInfo.packets removal below.
            sink.packetParsed(
                conv.getEntityId(),
                buildPacketInfo(
                    stringPool,
                    frameNumber,
                    timestamp,
                    srcIp,
                    srcPort,
                    dstIp,
                    dstPort,
                    protocol,
                    packetSize,
                    info,
                    payloadHex));
          }
        }
      }

      stderrThread.join(5000);
      int exitCode = process.waitFor();
      if (exitCode != 0 && packetNumber == 0) {
        String stderr = stderrBuf.toString().trim();
        log.error("tshark exited with code {} and parsed 0 packets. stderr: {}", exitCode, stderr);
        throw new RuntimeException(
            "tshark failed to parse PCAP file (exit " + exitCode + "): " + stderr);
      }

    } catch (RuntimeException e) {
      throw e;
    } catch (Exception e) {
      throw new RuntimeException("tshark parsing failed: " + e.getMessage(), e);
    }

    // Flush whatever the sink is still holding buffered. Only reached on the success path: a
    // failed parse throws above and the whole analysis transaction rolls back, so there is nothing
    // to reconcile with a partially-flushed buffer on that path.
    sink.finish();

    result.setPacketCount(packetNumber);
    result.setConversations(new ArrayList<>(conversationMap.values()));
    result.setHostTtls(hostTtls);
    result.setHostTtlObservations(hostTtlObservations);
    Map<String, LinkedHashSet<String>> claims = new HashMap<>(hostMacObservations);
    linkLocalClaims.forEach((ip, macs) -> claims.computeIfAbsent(ip, k -> new LinkedHashSet<>()).addAll(macs));
    result.setHostMacs(attributeMacs(ethMacsByIp, claims));
    result.setHostMacObservations(hostMacObservations);
    result.setArpClaimWindows(arpClaimWindows);
    result.setHostTtlWindows(hostTtlWindows);

    log.info(
        "PCAP analysis completed: {} packets, {} bytes, {} conversations",
        result.getPacketCount(),
        result.getTotalBytes(),
        result.getConversations().size());

    return result;
  }

  // ---------------------------------------------------------------------------
  // Helpers
  // ---------------------------------------------------------------------------

  /**
   * Pool for the values every packet repeats (#779).
   *
   * <p>A capture has a few hundred distinct addresses and a handful of protocols, but millions of
   * packets, and {@code split()} hands back a fresh String for each one. At ~776 bytes per
   * PacketInfo, 1.7M packets need ~1.26 GB against a 1 GB heap — which is the OutOfMemoryError.
   * Addresses and protocols are ~150 of those bytes and are almost entirely duplicates.
   *
   * <p>A local map rather than {@link String#intern()}: intern's table is JVM-wide and permanent,
   * so a capture's addresses would outlive the analysis that read them. This is discarded with the
   * parse.
   *
   * <p>Capped at {@link #MAX_POOL_SIZE} distinct entries (#797). Nothing stops a capture from
   * containing more distinct addresses than a normal network does — a spoofed-source flood, a
   * scan of the whole internet, malformed traffic — and an unbounded pool would then reproduce the
   * exact failure it exists to prevent, just moved from one Java object per packet to one entry
   * per distinct value. Past the cap, already-pooled values keep deduplicating (a cheap map read);
   * new ones stop being added and are returned unpooled, so cardinality above the cap costs memory
   * proportional to itself again rather than growing the pool without limit.
   */
  private static final int MAX_POOL_SIZE = 50_000;

  /**
   * An Ethernet source MAC that is the source for at least this many IPs, none of which it claims
   * by ARP, is a router: the IPs behind it are off-subnet hosts whose frames it forwards (#918).
   */
  static final int ROUTER_MAC_MIN_IPS = 3;

  /**
   * An "IP is at MAC" claim, from ARP or IPv6 Neighbor Discovery: the MAC that owns the address,
   * and when the claim was first and last made (#918 item 3). Two MACs claiming one address on one
   * segment is a conflict (#461).
   */
  private static void recordClaim(
      Map<String, LinkedHashSet<String>> observations,
      Map<String, Map<String, LocalDateTime[]>> windows,
      String ip,
      String mac,
      LocalDateTime at) {
    observations.computeIfAbsent(ip, k -> new LinkedHashSet<>()).add(mac);
    LocalDateTime[] w =
        windows
            .computeIfAbsent(ip, k -> new java.util.LinkedHashMap<>())
            .computeIfAbsent(mac, k -> new LocalDateTime[] {at, at});
    if (at.isBefore(w[0])) w[0] = at;
    if (at.isAfter(w[1])) w[1] = at;
  }

  /**
   * An NDP claim (#1357): a global or unique-local address is owned like an ARP-claimed one; a
   * link-local one only attributes its MAC, since fe80::/10 repeats on every link.
   */
  private static void ndClaim(
      String ip,
      String mac,
      LocalDateTime at,
      Map<String, LinkedHashSet<String>> observations,
      Map<String, Map<String, LocalDateTime[]>> windows,
      Map<String, LinkedHashSet<String>> linkLocal) {
    if (IpLocality.isLinkLocal(ip)) {
      linkLocal.computeIfAbsent(ip, k -> new LinkedHashSet<>()).add(mac);
    } else {
      recordClaim(observations, windows, ip, mac, at);
    }
  }

  /**
   * One MAC per source IP, for classification and the host's MAC field (#918).
   *
   * <p>Until #918 this was simply the first {@code eth.src} seen for the IP. For an off-subnet host
   * that's the gateway's MAC, because routed frames carry the router's address. On a real 635-host
   * capture, 149 internet hosts were all recorded with one router's MAC (and its manufacturer,
   * which also fed the device classifier). Now:
   *
   * <ol>
   *   <li>A MAC that claimed the IP by ARP wins. ARP is the "this address is mine" statement, the
   *       same source #461/#467 use.
   *   <li>Otherwise the first {@code eth.src}, unless that MAC is a router: the source for
   *       {@link #ROUTER_MAC_MIN_IPS} or more IPs it never claimed by ARP.
   *   <li>Otherwise no MAC. An off-subnet host's real MAC isn't in the capture, and leaving it
   *       empty is honest, where the router's MAC was wrong.
   * </ol>
   */
  static Map<String, String> attributeMacs(
      Map<String, LinkedHashSet<String>> ethMacsByIp, Map<String, LinkedHashSet<String>> arpMacsByIp) {
    Map<String, Integer> unclaimedIpsByMac = new HashMap<>();
    ethMacsByIp.forEach(
        (ip, macs) -> {
          Set<String> claimed = arpMacsByIp.getOrDefault(ip, new LinkedHashSet<>());
          for (String mac : macs) {
            if (!claimed.contains(mac)) unclaimedIpsByMac.merge(mac, 1, Integer::sum);
          }
        });
    Map<String, String> result = new HashMap<>();
    Set<String> ips = new java.util.HashSet<>(ethMacsByIp.keySet());
    ips.addAll(arpMacsByIp.keySet());
    for (String ip : ips) {
      LinkedHashSet<String> arp = arpMacsByIp.get(ip);
      if (arp != null && !arp.isEmpty()) {
        result.put(ip, arp.iterator().next());
        continue;
      }
      LinkedHashSet<String> eth = ethMacsByIp.get(ip);
      if (eth == null) continue;
      for (String mac : eth) {
        if (unclaimedIpsByMac.getOrDefault(mac, 0) < ROUTER_MAC_MIN_IPS) {
          result.put(ip, mac);
          break;
        }
      }
    }
    return result;
  }

  private static String pooled(Map<String, String> pool, String value) {
    if (value == null) return null;
    if (pool.size() >= MAX_POOL_SIZE) {
      String existing = pool.get(value);
      return existing != null ? existing : value;
    }
    String existing = pool.putIfAbsent(value, value);
    return existing != null ? existing : value;
  }

  private PacketInfo buildPacketInfo(
      Map<String, String> pool,
      long packetNumber,
      LocalDateTime timestamp,
      String srcIp,
      Integer srcPort,
      String dstIp,
      Integer dstPort,
      String protocol,
      int packetSize,
      String info,
      String payloadHex) {

    PacketInfo pkt = new PacketInfo();
    pkt.setPacketNumber(packetNumber);
    pkt.setTimestamp(timestamp);
    pkt.setSrcIp(pooled(pool, srcIp));
    pkt.setSrcPort(srcPort);
    pkt.setDstIp(pooled(pool, dstIp));
    pkt.setDstPort(dstPort);
    pkt.setProtocol(pooled(pool, protocol));
    pkt.setPacketSize(packetSize);
    pkt.setInfo(info);
    pkt.setPayload(payloadHex);
    pkt.setDetectedFileType(FileSignatureDetector.detect(TsharkHexUtil.toBytes(payloadHex)));
    return pkt;
  }

  /** Return the first comma-separated value, or the original string if no comma. */
  private String firstValue(String s) {
    if (s == null || s.isEmpty()) return s;
    int comma = s.indexOf(',');
    return comma < 0 ? s : s.substring(0, comma);
  }

  private void incrementProtocolCount(PcapAnalysisResult result, String protocol, int packetSize) {
    result.getProtocolCounts().merge(protocol, 1L, Long::sum);
    result.getProtocolBytes().merge(protocol, (long) packetSize, Long::sum);
  }

  /** The conversation's transport: TCP or UDP when it has ports, else the packet's own label. */
  static String transportOf(String tcpSport, String udpSport, String label) {
    if (tcpSport != null && !tcpSport.isEmpty()) return "TCP";
    if (udpSport != null && !udpSport.isEmpty()) return "UDP";
    return label;
  }

  /** A label that names only the transport, which a more specific one should replace. */
  static boolean isBareTransport(String label) {
    return label == null || "TCP".equals(label) || "UDP".equals(label);
  }

  // ---------------------------------------------------------------------------
  // Result classes
  // ---------------------------------------------------------------------------

  @lombok.Data
  public static class PcapAnalysisResult {
    private Long packetCount = 0L;
    private Long totalBytes = 0L;
    private LocalDateTime startTime;
    private LocalDateTime endTime;
    private Map<String, Long> protocolCounts;
    private Map<String, Long> protocolBytes;
    private List<ConversationInfo> conversations;

    /** First-seen TTL value per source IP address. */
    private Map<String, Integer> hostTtls = new HashMap<>();

    /** Every TTL seen per source IP (up to 16), lowest first (#918 item 1c). */
    private Map<String, java.util.TreeSet<Integer>> hostTtlObservations = new HashMap<>();

    /** First-seen Ethernet source MAC address per source IP address. */
    private Map<String, String> hostMacs = new HashMap<>();

    /** All distinct source MACs seen per source IP (>1 ⇒ possible overlapping networks, #461). */
    private Map<String, LinkedHashSet<String>> hostMacObservations = new HashMap<>();

    /** Per IP, per ARP-claimed MAC: when the claim was first and last seen (#918 item 3). */
    private Map<String, Map<String, LocalDateTime[]>> arpClaimWindows = new HashMap<>();

    /** Per source IP, per TTL: when it was first and last sent, and how often (#918 slice 2). */
    private Map<String, Map<String, TtlWindow>> hostTtlWindows = new HashMap<>();
  }

  /** When one TTL was first and last seen from an address, and in how many packets. */
  public static final class TtlWindow {
    private LocalDateTime first;
    private LocalDateTime last;
    private long packets;
    private final int ttl;
    private final String mac;

    public TtlWindow(LocalDateTime at, int ttl, String mac) {
      this.first = at;
      this.last = at;
      this.ttl = ttl;
      this.mac = mac;
    }

    public int ttl() {
      return ttl;
    }

    public String mac() {
      return mac;
    }

    void see(LocalDateTime at) {
      if (at.isBefore(first)) first = at;
      if (at.isAfter(last)) last = at;
      packets++;
    }

    public LocalDateTime first() {
      return first;
    }

    public LocalDateTime last() {
      return last;
    }

    public long packets() {
      return packets;
    }
  }

  @lombok.Data
  public static class ConversationInfo {
    private String srcIp;
    private Integer srcPort;
    private String dstIp;
    private Integer dstPort;

    /**
     * The endpoint that opened the connection — the one that sent SYN without ACK (#496).
     *
     * <p><b>Not the same as {@link #srcIp}.</b> Conversation keys are normalised so that A→B and
     * B→A share one bucket, which means srcIp is "whichever endpoint sorted first", not "who
     * started it". Direction used to be lost entirely at this point, which is why the frontend
     * resorted to guessing a host's role from port numbers — and why a server on a high port
     * (:4434) was called a client.
     *
     * <p><b>Null means unknown, never "nobody initiated".</b> UDP, ICMP and ARP have no handshake;
     * a capture can also begin mid-flow and miss the SYN. Guessing from ports to fill the gap is
     * the bug, not the fallback.
     */
    private String initiatorIp;

    private Integer initiatorPort;
    /** The row's display label: the most specific one its packets showed ("TLSV1.2"). */
    private String protocol;
    /**
     * TCP or UDP (or the label for portless traffic): what the conversation is keyed on, and what
     * other tools' flow records (nDPI, tshark, Suricata) are matched by. Never the display label,
     * which changes as a connection goes from its "TCP" SYN to "TLSV1.2" records.
     */
    private String transport;
    /** The flow's 802.1Q VLAN (#464), from tshark enrichment; null when untagged. */
    private Integer vlanId;
    /** IP fragments this flow's packets arrived in (#345), from tshark enrichment; null when none. */
    private Integer fragmentedPackets;
    private String appName;
    /**
     * The protocol name a detection rule gives it (#358); null for none. Kept apart from
     * {@code appName}, which stays nDPI's for the rest of analysis, and written as the row's
     * app_name when it's saved.
     */
    private String ruleAppName;
    /** The rule that named it (#358); null when {@code appName} is nDPI's. */
    private String appNamedBy;
    private String tsharkProtocol;
    private List<String> flowRisks = new ArrayList<>();
    private List<String> customSignatures = new ArrayList<>();
    private List<String> suricataAlerts = new ArrayList<>();
    /** Each alert behind {@code suricataAlerts} in full (#1265), persisted to ids_alerts. */
    private List<SuricataService.AlertEvent> idsAlertEvents = new ArrayList<>();
    /** How many alerts Suricata logged on this conversation (#1284); idsAlertEvents may be fewer. */
    private int idsAlertTotal;
    /** The flow idsAlertTotal counts, either way round: conversations sharing it are counted once. */
    private String idsAlertFlow;
    /** Suricata's protocol anomalies on this conversation (#1268), persisted to suricata_anomalies. */
    private List<SuricataService.Anomaly> suricataAnomalies = new ArrayList<>();
    /** What one host did to another over SMB and RPC (#1266), persisted to remote_operations. */
    private List<SmbRpcRecords.Operation> remoteOperations = new ArrayList<>();
    /** The tickets and errors a KDC returned on this conversation (#1267), to kerberos_exchanges. */
    private List<KerberosRecords.Exchange> kerberosExchanges = new ArrayList<>();
    private List<String> httpUserAgents = new ArrayList<>();
    private String category;
    private String hostname;
    /** Each side's MAC (#462): the first eth.src seen from srcIp, and from dstIp. */
    private String srcMac;
    private String dstMac;
    private String ja3Client;
    private String ja3Server;
    private String ja4Client;
    private String tlsVersion;
    private String tlsIssuer;
    private String tlsSubject;
    private LocalDateTime tlsNotBefore;
    private LocalDateTime tlsNotAfter;
    /** The server certificate's detail (#1235), from Suricata's logged DER; null when not seen. */
    private com.tracepcap.analysis.spi.ConversationLookup.CertFacts tlsCert;
    private Long packetCount;
    private Long totalBytes;
    /** Bytes sent by {@link #srcIp} (to dstIp), and by dstIp (to srcIp). */
    private long bytesSrcToDst;
    private long bytesDstToSrc;
    /** Packets sent each way, likewise (#427). */
    private long packetsSrcToDst;
    private long packetsDstToSrc;
    private LocalDateTime startTime;
    private LocalDateTime endTime;

    /**
     * This conversation's persisted row id, assigned by {@link ParseSink#conversationStarted} the
     * moment the conversation is first seen (#779). There is deliberately no in-memory packet list
     * here any more — packets are handed to the sink as they are parsed and never held on this
     * object, which is what makes a capture's size independent of the parser's heap use. A stage
     * that needs this conversation's packets (e.g. custom-signature payload matching) reads them
     * back from the database by this id instead.
     */
    private UUID entityId;

    /** The handshake as seen so far (#1233); TCP conversations only. */
    @lombok.Getter(lombok.AccessLevel.NONE)
    @lombok.Setter(lombok.AccessLevel.NONE)
    @lombok.EqualsAndHashCode.Exclude
    @lombok.ToString.Exclude
    private TcpHandshake handshake;

    /** Feeds one TCP packet's flags to the handshake. */
    public void observeTcp(String srcIp, Integer srcPort, boolean syn, boolean ack, boolean rst) {
      if (handshake == null) handshake = new TcpHandshake();
      handshake.observe(srcIp, srcPort, syn, ack, rst);
    }

    /** How the connection went, or null when unknown (not TCP, or the SYN wasn't captured). */
    public TcpHandshake.Outcome getConnectionOutcome() {
      return handshake == null ? null : handshake.outcome();
    }
  }

  // ---------------------------------------------------------------------------
  // Streaming sink (#779)
  // ---------------------------------------------------------------------------

  /**
   * What {@link #analyzePcapFile} hands each conversation and packet to as it parses, instead of
   * accumulating the whole capture and returning it in one object.
   *
   * <p>The parser stays free of persistence concerns — it calls this interface and nothing else —
   * while the caller (which owns the database dependencies and the transaction) decides how and
   * when writes actually happen: buffering, batching, flushing, all live on the sink's side.
   */
  public interface ParseSink {

    /**
     * Called once, the moment a 5-tuple is first seen. Implementations persist a stub row (the
     * 5-tuple and start time — everything known this early) and return its id, which every later
     * packet on this conversation is attributed to.
     */
    UUID conversationStarted(ConversationStub stub);

    /**
     * Called once per packet, immediately after it is parsed. Implementations are expected to
     * buffer and batch rather than write one row per call; whatever the buffering scheme, it must
     * not retain packets beyond what a bounded buffer needs, or this defeats the point.
     */
    void packetParsed(UUID conversationId, PacketInfo packet);

    /**
     * Called once, after the last packet of a successful parse, so the sink can flush anything
     * still buffered. Not called if parsing fails — see the call site's comment.
     */
    void finish();
  }

  /** The fields of a conversation known the instant it is first seen — before any aggregate has
   * accumulated a single packet. */
  public record ConversationStub(
      String srcIp,
      Integer srcPort,
      String dstIp,
      Integer dstPort,
      String protocol,
      LocalDateTime startTime) {}

  @lombok.Data
  public static class PacketInfo {
    private Long packetNumber;
    private LocalDateTime timestamp;
    private String srcIp;
    private Integer srcPort;
    private String dstIp;
    private Integer dstPort;
    private String protocol;
    private Integer packetSize;
    private String info;

    /** First {@link PacketEntity#PAYLOAD_BYTE_LIMIT} bytes as a lowercase hex string, or null. */
    private String payload;

    /** File type detected from magic bytes, or null if unknown. */
    private String detectedFileType;
  }
}
