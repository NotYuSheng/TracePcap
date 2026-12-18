package com.tracepcap.monitor.service;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * A host's usual traffic (#429): the median of what it sent, and moved in all, over the earlier
 * captures it appears in. The median, so one unusual week doesn't move the bar; only captures it's
 * in, so a laptop that's away some weeks isn't "usually zero". Pure.
 */
public final class VolumeBaseline {

  /** A host's usual sent and total bytes, over this many earlier captures. */
  public record Usual(long sent, long total, int captures) {}

  /** At least this many earlier captures with the host, or there's no usual to compare against. */
  public static final int MIN_CAPTURES = 2;

  /** At most this many earlier captures, the latest: a network's habits drift. */
  public static final int MAX_CAPTURES = 8;

  private VolumeBaseline() {}

  /** The host's usual, or null with fewer than {@link #MIN_CAPTURES} earlier captures to go on. */
  public static Usual of(String ip, List<Map<String, HostVolumes.Volume>> earlier) {
    List<HostVolumes.Volume> seen = new ArrayList<>();
    int from = Math.max(0, earlier.size() - MAX_CAPTURES);
    for (Map<String, HostVolumes.Volume> capture : earlier.subList(from, earlier.size())) {
      HostVolumes.Volume v = capture.get(ip);
      if (v != null) seen.add(v);
    }
    if (seen.size() < MIN_CAPTURES) return null;
    return new Usual(median(seen.stream().mapToLong(HostVolumes.Volume::sent).toArray()),
        median(seen.stream().mapToLong(HostVolumes.Volume::total).toArray()), seen.size());
  }

  static long median(long[] values) {
    long[] v = values.clone();
    Arrays.sort(v);
    int n = v.length;
    return n % 2 == 1 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2;
  }

  /** How many times its usual; 0 when there's nothing usual to divide by. */
  public static double ratio(long now, long usual) {
    return usual <= 0 ? 0 : (double) now / usual;
  }
}
