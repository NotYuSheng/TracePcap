package com.tracepcap.extraction.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Files carried by email and TFTP (#1483), on file-transfers.pcap (see its .gen.py). */
class ProtocolObjectsTest {

  private static final File PCAP = new File("src/test/resources/fixtures/file-transfers.pcap");
  private static final UUID SMTP = UUID.randomUUID();
  private static final UUID TFTP = UUID.randomUUID();

  /** The fixture's two conversations, by their endpoints. */
  private final List<String> asked = new ArrayList<>();
  private final ProtocolObjects.Conversations convs = (s, sp, d, dp) -> {
    asked.add(s + ":" + sp + ">" + d + ":" + dp);
    if (("10.0.0.20".equals(s) && Integer.valueOf(51000).equals(sp)) || ("10.0.0.20".equals(d) && Integer.valueOf(51000).equals(dp))) return SMTP;
    if ("10.0.0.2".equals(s) && "10.0.0.30".equals(d)) return TFTP;
    return null;
  };

  private static boolean tshark() {
    try {
      return new ProcessBuilder("tshark", "--version").start().waitFor() == 0;
    } catch (Exception e) {
      return false;
    }
  }

  @Test
  void anEmailIsExportedWithItsHeaders_andItsAttachmentAsItsOwnFile(@TempDir Path dir) {
    assumeTrue(tshark(), "tshark not installed");
    var found = ProtocolObjects.email(PCAP, dir.toFile(), convs, 10_000_000);
    assertThat(found).singleElement().satisfies(f -> {
      assertThat(f.method()).isEqualTo("tshark_imf");
      assertThat(f.conversationId()).isEqualTo(SMTP);
      assertThat(f.detail()).isEqualTo(
          "Email from Alice Sender <alice@sender.example> to Bob Victim <bob@victim.example>: Invoice 4521");
      assertThat(f.attachments()).singleElement().satisfies(a -> {
        assertThat(a.name()).isEqualTo("invoice_4521.zip");
        assertThat(new String(a.data(), 0, 2)).isEqualTo("PK");
      });
    });
  }

  @Test
  void aTftpTransferIsReassembledFromItsBlocks(@TempDir Path dir) throws Exception {
    assumeTrue(tshark(), "tshark not installed");
    var found = ProtocolObjects.tftp(PCAP, dir.toFile(), convs, 10_000_000);
    assertThat(found).singleElement().satisfies(f -> {
      assertThat(f.name()).isEqualTo("payload.bin");
      assertThat(f.conversationId()).isEqualTo(TFTP);
      assertThat(f.detail()).isEqualTo("TFTP read of payload.bin (10.0.0.2 → 10.0.0.30)");
    });
    byte[] data = Files.readAllBytes(found.get(0).file().toPath());
    assertThat(data).hasSize(702);
    assertThat(new String(data, 0, 2)).isEqualTo("MZ");
  }

  @Test
  void blocksJoinInOrder_aRetransmissionOnce_andAnOversizedTransferIsDropped() {
    List<String[]> rows = List.of(
        new String[] {"1", "", "boot.img", "", "10.0.0.9", "4000", "10.0.0.1", "69", ""},
        new String[] {"3", "2", "", "", "10.0.0.1", "5000", "10.0.0.9", "4000", "6364"},
        new String[] {"3", "1", "", "", "10.0.0.1", "5000", "10.0.0.9", "4000", "6162"},
        new String[] {"3", "1", "", "", "10.0.0.1", "5000", "10.0.0.9", "4000", "6162"});
    var t = ProtocolObjects.tftpTransfers(rows, 100);
    assertThat(t).singleElement().satisfies(x -> {
      assertThat(x.name()).isEqualTo("boot.img");
      assertThat(x.read()).isTrue();
      assertThat(new String(x.data())).isEqualTo("abcd");
    });
    assertThat(ProtocolObjects.tftpTransfers(rows, 3)).isEmpty();
  }

  @Test
  void smbNamesAreUnescaped_andTheirBaseNameTaken() {
    assertThat(ProtocolObjects.unescape("%5cshare%5cdrop%5cpayload.exe")).isEqualTo("\\share\\drop\\payload.exe");
    assertThat(ProtocolObjects.baseName("\\share\\drop\\payload.exe")).isEqualTo("payload.exe");
    assertThat(ProtocolObjects.baseName("a/b/c.txt")).isEqualTo("c.txt");
  }

  @Test
  void pastBlock65535TheNumberWraps_andANewRequestStartsANewTransfer() {
    List<String[]> rows = new ArrayList<>();
    rows.add(new String[] {"1", "", "big.img", "", "10.0.0.9", "4000", "10.0.0.1", "69", ""});
    rows.add(new String[] {"3", "65535", "", "", "10.0.0.1", "5000", "10.0.0.9", "4000", "61"});
    rows.add(new String[] {"3", "0", "", "", "10.0.0.1", "5000", "10.0.0.9", "4000", "62"});
    // The same client and ports ask again: a second transfer, not more of the first.
    rows.add(new String[] {"1", "", "other.img", "", "10.0.0.9", "4000", "10.0.0.1", "69", ""});
    rows.add(new String[] {"3", "1", "", "", "10.0.0.1", "5000", "10.0.0.9", "4000", "63"});
    var t = ProtocolObjects.tftpTransfers(rows, 100);
    assertThat(t).extracting(ProtocolObjects.Transfer::name).containsExactly("big.img", "other.img");
    assertThat(new String(t.get(0).data())).isEqualTo("ab");
    assertThat(new String(t.get(1).data())).isEqualTo("c");
  }

  @Test
  void anSmbFileIsMatchedByItsPath_notJustItsName() {
    List<String[]> named = List.of(
        new String[] {"drop\\payload.exe", "", "\\\\srvA\\share1", "10.0.0.5", "50000", "10.0.0.1", "445"},
        new String[] {"x\\payload.exe", "", "\\\\srvB\\share2", "10.0.0.6", "50001", "10.0.0.2", "445"});
    assertThat(ProtocolObjects.bestRequest("\\x\\payload.exe", named)[5]).isEqualTo("10.0.0.2");
    assertThat(ProtocolObjects.bestRequest("\\drop\\payload.exe", named)[5]).isEqualTo("10.0.0.1");
    // Only the name to go on, and two requests have it: none, rather than the wrong share.
    assertThat(ProtocolObjects.bestRequest("payload.exe", named)).isNull();
  }

  @Test
  void anUnreadablePartSkipsOnlyItself(@TempDir Path dir) throws Exception {
    File eml = dir.resolve("m.eml").toFile();
    Files.writeString(eml.toPath(), String.join("\r\n",
        "From: a@x.example", "To: b@y.example", "Subject: Mixed", "MIME-Version: 1.0",
        "Content-Type: multipart/mixed; boundary=\"B\"", "",
        "--B", "Content-Type: text/plain; charset=\"x-unknown-charset\"", "", "hello",
        "--B", "Content-Type: application/octet-stream; name=\"a.bin\"",
        "Content-Disposition: attachment; filename=\"a.bin\"", "Content-Transfer-Encoding: base64", "",
        "QUJD", "--B--", ""));
    var mail = ProtocolObjects.parse(eml, 1000);
    assertThat(mail.subject()).isEqualTo("Mixed");
    assertThat(mail.attachments()).singleElement().satisfies(a -> {
      assertThat(a.name()).isEqualTo("a.bin");
      assertThat(new String(a.data())).isEqualTo("ABC");
    });
  }

  @Test
  void aRepeatedSubjectsCopyNumberPicksItsConversation() {
    assertThat(ProtocolObjects.copyNumber("Re invoice.eml")).isZero();
    assertThat(ProtocolObjects.copyNumber("Re invoice(2).eml")).isEqualTo(2);
  }
}
