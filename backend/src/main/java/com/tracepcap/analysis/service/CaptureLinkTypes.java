package com.tracepcap.analysis.service;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import lombok.extern.slf4j.Slf4j;

/**
 * Splits a pcapng that mixes link-layer types into one pcap per type (#1273).
 *
 * <p>Suricata reads captures through libpcap, which can't read a pcapng whose interfaces have
 * different link types (Ethernet beside Linux cooked, raw IP or loopback, as multi-interface
 * Wireshark captures often are): it decodes 0 packets, and the capture gets no IDS alerts. Each part
 * written here has one link type, so Suricata reads it; the parts' records still resolve onto the
 * conversations by 5-tuple.
 *
 * <p>A plain pcap has one link type by definition, so only pcapng is checked, and a pcapng whose
 * interfaces agree is used as it is.
 */
@Slf4j
final class CaptureLinkTypes {

  private CaptureLinkTypes() {}

  /** One link type in a capture: Wireshark's encapsulation number and short name, and its packets. */
  record LinkType(int encap, String name, long packets) {}

  /** A capture tool gets this long per step; a split capture is already through upload limits. */
  private static final long STEP_TIMEOUT_MINUTES = 10;

  /** pcapng's Section Header Block type, the file's first four bytes. */
  private static final byte[] PCAPNG_MAGIC = {0x0A, 0x0D, 0x0D, 0x0A};

  // capinfos -I: "Encapsulation = Raw IP (7 - rawip)" then, later in the same interface's block,
  // "Number of packets = 39427".
  private static final Pattern ENCAPSULATION =
      Pattern.compile("Encapsulation = .*\\((\\d+) - ([A-Za-z0-9_.-]+)\\)\\s*$");
  private static final Pattern PACKETS = Pattern.compile("Number of packets = (\\d+)");

  /**
   * The capture as Suricata can read it: the file itself, or one pcap per link type written into
   * {@code dir} when it mixes them. Falls back to the file itself when it can't be split.
   */
  static List<File> readableParts(File capture, Path dir) {
    try {
      if (!isPcapng(capture)) return List.of(capture);
      List<LinkType> types = linkTypes(run(List.of("capinfos", "-I", capture.getAbsolutePath())));
      if (types.size() < 2) return List.of(capture);
      log.info("{} mixes {} link types ({}): Suricata reads each separately", capture.getName(),
          types.size(), types.stream().map(t -> t.name() + " " + t.packets()).toList());
      List<File> parts = new ArrayList<>();
      for (LinkType t : types) {
        if (t.packets() == 0) continue;
        Path mixed = dir.resolve("part-" + t.encap() + ".pcapng");
        Path part = dir.resolve("part-" + t.encap() + ".pcap");
        // tshark keeps every interface's description in what it writes, so the part is still a
        // mixed pcapng; editcap then writes it as a pcap of the one type its packets all have.
        run(List.of("tshark", "-r", capture.getAbsolutePath(), "-Y", "frame.encap_type == " + t.encap(),
            "-w", mixed.toString()));
        run(List.of("editcap", "-F", "pcap", "-T", t.name(), mixed.toString(), part.toString()));
        Files.deleteIfExists(mixed);
        parts.add(part.toFile());
      }
      return parts.isEmpty() ? List.of(capture) : parts;
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return List.of(capture);
    } catch (Exception e) {
      log.warn("Couldn't split {} by link type; Suricata reads it whole: {}", capture.getName(), e.getMessage());
      return List.of(capture);
    }
  }

  /** The distinct link types in {@code capinfos -I} output, with their packets summed. */
  static List<LinkType> linkTypes(String capinfos) {
    Map<Integer, LinkType> byEncap = new LinkedHashMap<>();
    LinkType current = null;
    for (String line : capinfos.split("\\R")) {
      Matcher e = ENCAPSULATION.matcher(line.trim());
      if (e.find()) {
        if (current != null) byEncap.merge(current.encap(), current, CaptureLinkTypes::sum);
        current = new LinkType(Integer.parseInt(e.group(1)), e.group(2), 0);
        continue;
      }
      Matcher p = PACKETS.matcher(line);
      if (current != null && p.find()) {
        current = new LinkType(current.encap(), current.name(), Long.parseLong(p.group(1)));
      }
    }
    if (current != null) byEncap.merge(current.encap(), current, CaptureLinkTypes::sum);
    return new ArrayList<>(byEncap.values());
  }

  private static LinkType sum(LinkType a, LinkType b) {
    return new LinkType(a.encap(), a.name(), a.packets() + b.packets());
  }

  static boolean isPcapng(File f) throws IOException {
    try (InputStream in = Files.newInputStream(f.toPath())) {
      byte[] head = in.readNBytes(4);
      return java.util.Arrays.equals(head, PCAPNG_MAGIC);
    }
  }

  private static String run(List<String> command) throws IOException, InterruptedException {
    Process p = new ProcessBuilder(command).redirectErrorStream(true).start();
    try {
      // Read on this thread: the output is small (capinfos) or empty (tshark/editcap writing files).
      String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
      if (!p.waitFor(STEP_TIMEOUT_MINUTES, TimeUnit.MINUTES)) throw new IOException(command.get(0) + " timed out");
      if (p.exitValue() != 0) {
        throw new IOException(command.get(0) + " exited " + p.exitValue() + ": " + out.strip());
      }
      return out;
    } finally {
      if (p.isAlive()) p.destroyForcibly();
    }
  }
}
