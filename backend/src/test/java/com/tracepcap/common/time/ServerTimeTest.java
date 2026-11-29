package com.tracepcap.common.time;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import org.junit.jupiter.api.Test;

/** Every stored time is UTC, whatever zone the JVM was started in (#1403). */
class ServerTimeTest {

  /** hp-sub.pcap's first packet: tshark frame.time_epoch 1594115193 is 09:46:33 UTC. */
  @Test
  void aPacketTimeIsStoredAsItsUtcClock() {
    LocalDateTime stored = ServerTime.ofEpochSeconds(1594115193.25);

    assertThat(stored).isEqualTo(LocalDateTime.parse("2020-07-07T09:46:33.250"));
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
  void theZoneIsUtc() {
    assertThat(ServerTime.zone()).isEqualTo(ZoneOffset.UTC);
  }

  @Test
  void theApiSendsAnInstant() {
    assertThat(ServerTime.iso(LocalDateTime.parse("2020-07-07T09:46:33.959"))).isEqualTo("2020-07-07T09:46:33.959Z");
  }

  /** A browser's toISOString, an offset, or no zone at all (UTC), with a space or a T. */
  @Test
  void aSentTimeIsReadWithItsOffsetOrAsUtc() {
    LocalDateTime stored = LocalDateTime.parse("2020-07-07T09:46:33");
    assertThat(ServerTime.parse("2020-07-07T09:46:33Z")).isEqualTo(stored);
    assertThat(ServerTime.parse("2020-07-07T17:46:33+08:00")).isEqualTo(stored);
    assertThat(ServerTime.parse("2020-07-07T09:46:33")).isEqualTo(stored);
    assertThat(ServerTime.parse("2020-07-07 09:46:33")).isEqualTo(stored);
  }
}
