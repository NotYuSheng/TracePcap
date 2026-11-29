package com.tracepcap.report;

import com.tracepcap.common.time.ServerTime;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.format.TextStyle;
import java.util.Locale;

/**
 * The clock a report is written on: the zone its reader chose in Settings (#1403), sent with the
 * request; UTC when none was sent. Every time a report prints goes through here, and the report
 * says which zone it is in.
 */
record ReportClock(ZoneId zone) {

  private static final DateTimeFormatter DAY = DateTimeFormatter.ofPattern("d MMM yyyy", Locale.ROOT);
  private static final DateTimeFormatter HM = DateTimeFormatter.ofPattern("HH:mm", Locale.ROOT);
  private static final DateTimeFormatter HMS = DateTimeFormatter.ofPattern("HH:mm:ss", Locale.ROOT);

  static final ReportClock UTC = new ReportClock(ZoneOffset.UTC);

  /** From the request's zone name; UTC when it is missing or not a zone. */
  static ReportClock of(String zone) {
    return new ReportClock(ServerTime.viewerZone(zone));
  }

  /** The zone's short name: "UTC", "SGT", "BST". */
  String label() {
    if (zone.normalized().equals(ZoneOffset.UTC)) return "UTC";
    return zone.getDisplayName(TextStyle.SHORT, Locale.ENGLISH);
  }

  private LocalDateTime local(LocalDateTime stored) {
    return ServerTime.inZone(stored, zone);
  }

  /** "7 Jul 2020" */
  String day(LocalDateTime t) {
    return local(t).format(DAY);
  }

  /** "17:46" */
  String hm(LocalDateTime t) {
    return local(t).format(HM);
  }

  /** "17:46:33" */
  String hms(LocalDateTime t) {
    return local(t).format(HMS);
  }

  /** "7 Jul 2020 17:46 SGT" */
  String stamp(LocalDateTime t) {
    return day(t) + " " + hm(t) + " " + label();
  }

  /** Whether two stored times fall on the same day on this clock. */
  boolean sameDay(LocalDateTime a, LocalDateTime b) {
    return local(a).toLocalDate().equals(local(b).toLocalDate());
  }
}
