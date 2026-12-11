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
}
