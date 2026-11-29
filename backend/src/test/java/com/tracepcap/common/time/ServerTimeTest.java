package com.tracepcap.common.time;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.TimeZone;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class ServerTimeTest {

  private TimeZone saved;

  @BeforeEach
  void singapore() {
    saved = TimeZone.getDefault();
    TimeZone.setDefault(TimeZone.getTimeZone("Asia/Singapore"));
  }

  @AfterEach
  void restore() {
    TimeZone.setDefault(saved);
  }

  /** hp-sub.pcap's first packet: tshark frame.time_epoch 1594115193 is 09:46:33 UTC (#1403). */
  @Test
  void aPacketTimeComesBackAsTheInstantItWas() {
    LocalDateTime stored = ServerTime.ofEpochSeconds(1594115193.25);

    assertThat(stored).isEqualTo(LocalDateTime.parse("2020-07-07T17:46:33.250"));
    assertThat(ServerTime.toInstant(stored)).isEqualTo(Instant.parse("2020-07-07T09:46:33.250Z"));
    assertThat(ServerTime.toEpochMilli(stored)).isEqualTo(1594115193250L);
  }

  @Test
  void millisRoundTrip() {
    assertThat(ServerTime.toEpochMilli(ServerTime.ofEpochMilli(1594115193250L))).isEqualTo(1594115193250L);
  }

  @Test
  void nullStaysNull() {
    assertThat(ServerTime.toEpochMilliOrNull(null)).isNull();
  }

  @Test
  void theApiSendsTheServersOffset() {
    assertThat(ServerTime.iso(LocalDateTime.parse("2020-07-07T17:46:33.959")))
        .isEqualTo("2020-07-07T17:46:33.959+08:00");
  }

  /** A browser's toISOString, an offset, or no zone at all (the server's), with a space or a T. */
  @Test
  void aSentTimeIsReadWithItsOffsetOrInTheServersZone() {
    LocalDateTime stored = LocalDateTime.parse("2020-07-07T17:46:33");
    assertThat(ServerTime.parse("2020-07-07T09:46:33Z")).isEqualTo(stored);
    assertThat(ServerTime.parse("2020-07-07T17:46:33+08:00")).isEqualTo(stored);
    assertThat(ServerTime.parse("2020-07-07T17:46:33")).isEqualTo(stored);
    assertThat(ServerTime.parse("2020-07-07 17:46:33")).isEqualTo(stored);
  }

  /** nDPI and Suricata print certificate dates in UTC. */
  @Test
  void aUtcClockBecomesAStoredTime() {
    assertThat(ServerTime.ofUtc(LocalDateTime.parse("2021-01-01T00:00:00")))
        .isEqualTo(LocalDateTime.parse("2021-01-01T08:00:00"));
    assertThat(ServerTime.inUtc(LocalDateTime.parse("2021-01-01T08:00:00")))
        .isEqualTo(LocalDateTime.parse("2021-01-01T00:00:00"));
  }
}
