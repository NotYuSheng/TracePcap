package com.tracepcap.conversation.anonymise;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.tracepcap.common.net.Cidr;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** An anonymised capture (#1485): nothing of who or what, the shape of the traffic intact. */
class PcapAnonymiserTest {

  private static final byte[] KEY = new byte[32];

  static {
    for (int i = 0; i < 32; i++) KEY[i] = (byte) (i * 7 + 3);
  }

  @TempDir Path dir;

  private static File fixture(String name) {
    return new File(PcapAnonymiserTest.class.getResource("/fixtures/" + name).getFile());
  }

  private record Run(byte[] bytes, PcapAnonymiser.Result result) {}

  private static Run run(String fixture, PcapAnonymiser.Options options) throws Exception {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (FileInputStream in = new FileInputStream(fixture(fixture))) {
      var result = new PcapAnonymiser(KEY, options).rewrite(in, out);
      return new Run(out.toByteArray(), result);
    }
  }

  private List<String> tshark(byte[] pcap, String filter, String... fields) throws Exception {
    Path file = dir.resolve("out-" + System.nanoTime() + ".pcap");
    Files.write(file, pcap);
    List<String> cmd = new ArrayList<>(List.of("tshark", "-r", file.toString(), "-T", "fields"));
    if (filter != null) cmd.addAll(List.of("-Y", filter));
    for (String f : fields) cmd.addAll(List.of("-e", f));
    Process p = new ProcessBuilder(cmd).redirectError(ProcessBuilder.Redirect.DISCARD).start();
    String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    p.waitFor();
    return out.lines().filter(l -> !l.isBlank()).toList();
  }

  private static boolean contains(byte[] haystack, byte[] needle) {
    outer:
    for (int i = 0; i + needle.length <= haystack.length; i++) {
      for (int j = 0; j < needle.length; j++) if (haystack[i + j] != needle[j]) continue outer;
      return true;
    }
    return false;
  }

  @Test
  void anFtpLoginLeavesNoPasswordNoAddressNoMac_andTheConversationsSurvive() throws Exception {
    Run run = run("ftp.pcap", new PcapAnonymiser.Options(false, Set.of()));
    byte[] original = Files.readAllBytes(fixture("ftp.pcap").toPath());

    assertThat(contains(original, "csanders".getBytes())).as("the fixture has the login").isTrue();
    assertThat(contains(run.bytes(), "csanders".getBytes())).isFalse();
    assertThat(contains(run.bytes(), "PASS".getBytes())).isFalse();
    for (String ip : run.result().addresses().keySet()) {
      assertThat(contains(run.bytes(), Cidr.addressBytes(ip))).as(ip).isFalse();
    }
    assertThat(run.result().macs()).isNotEmpty();
    run.result().macs().values().forEach(m -> assertThat(Integer.parseInt(m.substring(0, 2), 16) & 0x03).isEqualTo(0x02));

    // Same packets, same flows (by anonymised address), and Wireshark still reads it.
    assertThat(run.result().packets()).isEqualTo(tshark(original, null, "frame.number").size());
    List<String> flows = tshark(run.bytes(), "tcp.flags.syn==1 && tcp.flags.ack==0", "ip.src", "ip.dst", "tcp.dstport");
    assertThat(flows).contains(run.result().addresses().get("192.168.0.114") + "\t"
        + run.result().addresses().get("192.168.0.193") + "\t21");
  }

  @Test
  void addressesKeepTheirSharedPrefixes_andOneKeyGivesOneMapping() throws Exception {
    var a = run("ftp.pcap", new PcapAnonymiser.Options(false, Set.of())).result().addresses();
    var b = run("ftp.pcap", new PcapAnonymiser.Options(false, Set.of())).result().addresses();
    assertThat(a).isEqualTo(b);
    // 192.168.0.114 and 192.168.0.193 share 24 bits; so do their replacements.
    String x = a.get("192.168.0.114"), y = a.get("192.168.0.193");
    assertThat(x.substring(0, x.lastIndexOf('.'))).isEqualTo(y.substring(0, y.lastIndexOf('.')));
  }

  @Test
  void keptDnsHasItsNamesHashedAndItsAnswersAnonymised() throws Exception {
    Run cut = run("dhcp_address_reuse.pcap", new PcapAnonymiser.Options(false, Set.of()));
    assertThat(tshark(cut.bytes(), "dns.qry.name", "dns.qry.name")).as("cut: no names at all").isEmpty();

    Run kept = run("dhcp_address_reuse.pcap", new PcapAnonymiser.Options(false, Set.of("dns")));
    assertThat(contains(kept.bytes(), "office365".getBytes())).isFalse();
    List<String> answers = tshark(kept.bytes(), "dns.flags.response==1 && dns.a", "dns.qry.name", "dns.a");
    assertThat(answers).isNotEmpty();
    String[] first = answers.get(0).split("\t");
    String[] labels = first[0].split("\\.");
    assertThat(first[0]).hasSize("outlook.office365.com".length()).endsWith(".com");
    assertThat(labels).hasSize(3).doesNotContain("outlook", "office365");
    assertThat(first[1]).isEqualTo(kept.result().addresses().get("52.97.1.10"));
    // Kept payloads keep valid checksums, so a tool that checks them doesn't drop the packets.
    assertThat(tshark(kept.bytes(), "udp.port==53 && udp.checksum.status==\"Bad\"", "frame.number")).isEmpty();
  }

  @Test
  void vendorPrefixesStayWhenAsked() throws Exception {
    var macs = run("ftp.pcap", new PcapAnonymiser.Options(true, Set.of())).result().macs();
    macs.forEach((from, to) -> {
      assertThat(to.substring(0, 8)).isEqualTo(from.substring(0, 8));
      assertThat(to).isNotEqualTo(from);
    });
  }

  @Test
  void notAPcapIsRefused() {
    assertThatThrownBy(() -> new PcapAnonymiser(KEY, new PcapAnonymiser.Options(false, Set.of()))
            .rewrite(new ByteArrayInputStream("not a capture at all....".getBytes()), new ByteArrayOutputStream()))
        .isInstanceOf(PcapAnonymiser.UnsupportedCaptureException.class);
  }

  @Test
  void keptWebHasItsHostHashed_andCutWebHasNoRequestAtAll() throws Exception {
    Run cut = run("dhcp_address_reuse.pcap", new PcapAnonymiser.Options(false, Set.of()));
    assertThat(tshark(cut.bytes(), "http.request", "http.host")).isEmpty();

    Run kept = run("dhcp_address_reuse.pcap", new PcapAnonymiser.Options(false, Set.of("http")));
    List<String> hosts = tshark(kept.bytes(), "http.host", "http.host");
    assertThat(hosts).isNotEmpty().allSatisfy(h -> {
      assertThat(h).hasSize("connectivitycheck.gstatic.com".length()).endsWith(".com");
      assertThat(h).doesNotContain("gstatic", "connectivitycheck");
    });
    assertThat(tshark(kept.bytes(), "tcp.port==80 && tcp.checksum.status==\"Bad\"", "frame.number")).isEmpty();
  }

  @Test
  void anIpv6CaptureKeepsLinkLocalPrefixes_andLeavesNoOriginalAddress() throws Exception {
    Run run = run("ipv6-cases.pcap", new PcapAnonymiser.Options(false, Set.of()));
    run.result().addresses().forEach((from, to) -> {
      assertThat(to).isNotEqualTo(from);
      if (from.startsWith("fe80:")) assertThat(to).startsWith("fe80::");
      assertThat(contains(run.bytes(), Cidr.addressBytes(from))).as(from).isFalse();
    });
    assertThat(run.result().addresses().keySet()).anyMatch(a -> a.contains(":"));
  }

  @Test
  void aTableUnderTheSameKeyAgreesWithThePcap() throws Exception {
    Run run = run("ftp.pcap", new PcapAnonymiser.Options(false, Set.of()));
    var table = new PcapAnonymiser(KEY, new PcapAnonymiser.Options(false, Set.of()));
    run.result().addresses().forEach((from, to) -> assertThat(table.addressText(from)).isEqualTo(to));
    run.result().macs().forEach((from, to) -> assertThat(table.macText(from.toUpperCase())).isEqualTo(to));
    assertThat(table.addressText("255.255.255.255")).isEqualTo("255.255.255.255");
    assertThat(table.addressText("not an address")).isEqualTo("not an address");

    String name = table.nameText("ftp.Example.com");
    assertThat(name).hasSize("ftp.example.com".length()).endsWith(".com").doesNotContain("example", "ftp.");
    assertThat(table.nameText("ftp.example.com")).isEqualTo(name);
    assertThat(table.result().labels()).containsKeys("ftp", "example");
  }
}
