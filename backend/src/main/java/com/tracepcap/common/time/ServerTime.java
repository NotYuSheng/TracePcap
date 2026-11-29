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
 * <p>Every {@code LocalDateTime} in TracePcap is a UTC wall-clock time: the ones {@code
 * LocalDateTime.now()} stamps, and the packet, conversation and alert times read from a capture.
 * {@link #pinToUtc} makes the JVM's zone UTC before anything runs, whatever {@code TZ} the
 * container has, so {@code now()} and the database session (pgjdbc sends the JVM's zone) agree.
 * Which zone a person sees is a display choice, made in the browser. Conversions go through here
 * and nowhere else ({@code SharedConceptTest}).
 */
public final class ServerTime {

  private ServerTime() {}

  /** The system property holding the zone the JVM started in, before {@link #pinToUtc}. */
  public static final String STARTED_IN_PROPERTY = "tracepcap.started-in-zone";

  /** The zone every stored {@code LocalDateTime} is in. */
  public static ZoneId zone() {
    return ZoneOffset.UTC;
  }

  /**
   * Makes UTC the JVM's zone, keeping the zone it started in (the container's {@code TZ}) for the
   * migration that moves rows stored before UTC (V93). Call first thing in {@code main}.
   */
  public static void pinToUtc() {
    if (System.getProperty(STARTED_IN_PROPERTY) == null) {
      System.setProperty(STARTED_IN_PROPERTY, java.util.TimeZone.getDefault().getID());
    }
    java.util.TimeZone.setDefault(java.util.TimeZone.getTimeZone("UTC"));
  }

  /** The zone the JVM started in, before {@link #pinToUtc}: where rows stored before V93 were. */
  public static ZoneId startedIn() {
    // Through TimeZone, which knows every id the JVM accepted at start ("PST", "CTT", custom
    // offsets) where ZoneId.of alone would throw for some. TimeZone reads an id it doesn't know as
    // GMT; that must stop the upgrade, not pass for "already UTC".
    String id = System.getProperty(STARTED_IN_PROPERTY, java.util.TimeZone.getDefault().getID());
    java.util.TimeZone tz = java.util.TimeZone.getTimeZone(id);
    if ("GMT".equals(tz.getID()) && !id.matches("(?i)(GMT|UTC|UT|Z|Etc/(GMT|UTC|UCT|Universal|Zulu)|Universal|Zulu|UCT|GMT0|Greenwich)")) {
      throw new IllegalStateException("Unknown time zone '" + id + "' the server started in; set TZ to its IANA name");
    }
    return tz.toZoneId();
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

  /** A stored time as an ISO instant ("2020-07-07T09:46:33.959Z"), as the API sends it. */
  public static String iso(LocalDateTime at) {
    return at.atZone(zone()).format(java.time.format.DateTimeFormatter.ISO_OFFSET_DATE_TIME);
  }

  /** A stored time with {@code zone}'s offset ("2020-07-07T17:46:33.959+08:00"), for an export. */
  public static String iso(LocalDateTime at, ZoneId zone) {
    // Always with seconds, as a spreadsheet or script reading an export expects
    return at.atZone(zone()).withZoneSameInstant(zone).format(java.time.format.DateTimeFormatter.ISO_OFFSET_DATE_TIME);
  }

  /**
   * A time someone typed or sent: with an offset or "Z" it is that instant; without one, UTC. A space may stand for the "T". Throws {@link DateTimeParseException}.
   */
  public static LocalDateTime parse(String text) {
    String t = text.strip().replaceFirst("^(\\d{4}-\\d{2}-\\d{2})\\s+", "$1T");
    try {
      return of(OffsetDateTime.parse(t).toInstant());
    } catch (DateTimeParseException noOffset) {
      return LocalDateTime.parse(t);
    }
  }

  /** Whether {@code id} names a zone ("UTC", "Asia/Singapore"), for a person's display choice. */
  public static boolean isZone(String id) {
    try {
      ZoneId.of(id);
      return true;
    } catch (java.time.DateTimeException e) {
      return false;
    }
  }

  /**
   * The zone a person chose to read times in, for text the server writes for them (a report, an
   * export); UTC when they chose none, or "browser" (the server can't see the browser's zone, so
   * the client sends it resolved).
   */
  public static ZoneId viewerZone(String id) {
    return id != null && !id.isBlank() && isZone(id) ? ZoneId.of(id) : ZoneOffset.UTC;
  }

  /** A stored time on the clock of {@code zone}, for text written for a person. */
  public static LocalDateTime inZone(LocalDateTime at, ZoneId zone) {
    return at == null ? null : LocalDateTime.ofInstant(toInstant(at), zone);
  }
}
