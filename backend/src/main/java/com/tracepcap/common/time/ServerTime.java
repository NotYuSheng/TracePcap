package com.tracepcap.common.time;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.OffsetDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;

/**
 * The one way between a {@link LocalDateTime} and an instant (#1403).
 *
 * <p>Every {@code LocalDateTime} in TracePcap is a wall-clock time in the server's zone ({@code TZ},
 * {@code Asia/Singapore} in the image): the ones {@code LocalDateTime.now()} stamps, and the
 * packet, conversation and alert times read from a capture. Reading one back as UTC put every
 * capture time eight hours late, so conversions go through here and nowhere else ({@code
 * SharedConceptTest}).
 *
 * <p>Changing {@code TZ} on a deployment that already holds data shifts what it has stored.
 */
public final class ServerTime {

  private ServerTime() {}

  /** The zone every stored {@code LocalDateTime} is in. */
  public static ZoneId zone() {
    return ZoneId.systemDefault();
  }

  public static Instant toInstant(LocalDateTime at) {
    return at.atZone(zone()).toInstant();
  }

  public static long toEpochMilli(LocalDateTime at) {
    return toInstant(at).toEpochMilli();
  }

  /** Null-safe {@link #toEpochMilli}, for DTO fields. */
  public static Long toEpochMilliOrNull(LocalDateTime at) {
    return at == null ? null : toEpochMilli(at);
  }

  public static LocalDateTime of(Instant at) {
    return LocalDateTime.ofInstant(at, zone());
  }

  public static LocalDateTime ofEpochMilli(long millis) {
    return of(Instant.ofEpochMilli(millis));
  }

  /** A tshark {@code frame.time_epoch}: seconds, with a fraction, kept to the millisecond. */
  public static LocalDateTime ofEpochSeconds(double seconds) {
    return ofEpochMilli((long) (seconds * 1000));
  }

  /**
   * A wall-clock time that a tool printed in UTC (nDPI's and Suricata's certificate dates), as a
   * stored time.
   */
  public static LocalDateTime ofUtc(LocalDateTime utc) {
    return of(utc.toInstant(ZoneOffset.UTC));
  }

  /** The UTC wall clock of a stored time, for text that says "UTC". */
  public static LocalDateTime inUtc(LocalDateTime at) {
    return LocalDateTime.ofInstant(toInstant(at), ZoneOffset.UTC);
  }

  /** A stored time with the server's offset ("2020-07-07T17:46:33.959+08:00"), as the API sends it. */
  public static String iso(LocalDateTime at) {
    return at.atZone(zone()).toOffsetDateTime().toString();
  }

  /**
   * A time someone typed or sent: with an offset or "Z" it is that instant; without one, a time in
   * the server's zone. A space may stand for the "T". Throws {@link DateTimeParseException}.
   */
  public static LocalDateTime parse(String text) {
    String t = text.strip().replaceFirst("^(\\d{4}-\\d{2}-\\d{2})\\s+", "$1T");
    try {
      return of(OffsetDateTime.parse(t).toInstant());
    } catch (DateTimeParseException noOffset) {
      return LocalDateTime.parse(t);
    }
  }
}
