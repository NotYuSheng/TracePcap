package com.tracepcap.insights.service;

import java.util.Map;
import java.util.stream.Collectors;

/** How a change event's old and new values read in an insight prompt (network and snapshot). */
final class ChangeEventText {

  private ChangeEventText() {}

  /** Events an insight prompt lists at most (network and snapshot alike). */
  static final int MAX_EVENTS = 50;

  /** One value at most this long in a prompt: an artifact label can run to 500 characters. */
  static final int MAX_VALUE = 160;

  /** "vendor=Dell, type=LAPTOP", or "—" for none. */
  static String value(Map<String, Object> value) {
    if (value == null) return "—";
    // Blank fields (an org GeoIP didn't name, an unknown org kind) say nothing; leave them out.
    return value.entrySet().stream()
        .filter(e -> e.getValue() != null && !e.getValue().toString().isBlank())
        .map(e -> e.getKey() + "=" + clip(e.getValue().toString()))
        .collect(Collectors.joining(", "));
  }

  /**
   * An event's values for a prompt: " (was: …, now: …)", or just one side when the other is
   * empty. A new ASN has only a new value (its org and kind), and used to reach the LLM as a bare
   * number.
   */
  static String change(Map<String, Object> oldValue, Map<String, Object> newValue) {
    boolean was = oldValue != null && !value(oldValue).isEmpty();
    boolean now = newValue != null && !value(newValue).isEmpty();
    if (was && now) return " (was: " + value(oldValue) + ", now: " + value(newValue) + ")";
    if (now) return " (" + value(newValue) + ")";
    if (was) return " (was: " + value(oldValue) + ")";
    return "";
  }

  private static String clip(String v) {
    return v.length() <= MAX_VALUE ? v : v.substring(0, MAX_VALUE - 1) + "…";
  }
}
