package com.tracepcap.analysis.service;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.File;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/** Packets and bytes each way on every conversation, NetFlow-biflow style (#427), on a real capture. */
class DirectionCountersRealCaptureTest {

  private static final File PCAP =
      new File(DirectionCountersRealCaptureTest.class.getResource("/fixtures/ftp.pcap").getFile());

  private static final PcapParserService.ParseSink SINK =
      new PcapParserService.ParseSink() {
        public UUID conversationStarted(PcapParserService.ConversationStub stub) {
          return UUID.randomUUID();
        }

        public void packetParsed(UUID conversationId, PcapParserService.PacketInfo packet) {}

        public void finish() {}
      };

  private static PcapParserService.PcapAnalysisResult parse() {
    PcapParserService parser = new PcapParserService();
    org.springframework.test.util.ReflectionTestUtils.setField(parser, "maxConversations", 1000);
    return parser.analyzePcapFile(PCAP, SINK);
  }

  @Test
  void eachWayAddsUpToTheTotal_andATcpSessionGoesBothWays() {
    var conversations = parse().getConversations();
    assertThat(conversations).isNotEmpty();
    for (var c : conversations) {
      assertThat(c.getPacketsSrcToDst() + c.getPacketsDstToSrc()).as("packets of " + c.getSrcIp())
          .isEqualTo(c.getPacketCount());
      assertThat(c.getBytesSrcToDst() + c.getBytesDstToSrc()).as("bytes of " + c.getSrcIp())
          .isEqualTo(c.getTotalBytes());
    }
    assertThat(conversations).anySatisfy(c -> {
      assertThat(c.getPacketsSrcToDst()).isPositive();
      assertThat(c.getPacketsDstToSrc()).isPositive();
    });
  }
}
