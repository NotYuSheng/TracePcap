package com.tracepcap.knowledge.contributor;

import java.util.Arrays;

/**
 * How much a run of connections looks like a beacon (#375), after RITA: malware checks in with its
 * server on a timer, so its connections come at regular intervals and carry similar, small amounts.
 * People's traffic does neither. Pure.
 *
 * <ul>
 *   <li><b>Timing</b>, the mean of three: the intervals' symmetry (1 − |Bowley skew|); their
 *       steadiness (1 − median absolute deviation over a quarter of the interval, at least a
 *       second); and how fully the connections fill the span at that interval (none missed).
 *   <li><b>Size</b>, the mean of three: the sizes' symmetry; their steadiness (1 − median absolute
 *       deviation over 32 bytes); and their smallness (1 − median over 64 KB).
 * </ul>
 *
 * The score is the mean of timing and size, from 0 to 1.
 */
public final class BeaconScore {

  /** The parts of a score, for the answer to show its working. */
  public record Score(double score, double timing, double size, double intervalSeconds, double jitterSeconds,
      double spanSeconds, long medianBytes) {}

  private BeaconScore() {}

  /**
   * @param startSeconds each connection's start, in seconds, any order
   * @param bytes each connection's bytes, in the same order
   */
  public static Score of(double[] startSeconds, long[] bytes) {
    double[] t = startSeconds.clone();
    Arrays.sort(t);
    int n = t.length;
    if (n < 3) return new Score(0, 0, 0, 0, 0, 0, 0);
    double[] gaps = new double[n - 1];
    for (int i = 1; i < n; i++) gaps[i - 1] = t[i] - t[i - 1];
    double[] g = gaps.clone();
    Arrays.sort(g);
    double q1 = quantile(g, 0.25), q2 = quantile(g, 0.5), q3 = quantile(g, 0.75);
    double gapSkew = 1 - Math.abs(bowley(q1, q2, q3));
    double jitter = madm(g, q2);
    double steady = Math.max(0, 1 - jitter / Math.max(1.0, 0.25 * q2));
    double span = t[n - 1] - t[0];
    double expected = q2 > 0 ? span / q2 + 1 : n;
    double filled = Math.min(1, n / Math.max(1, expected));
    double timing = (gapSkew + steady + filled) / 3;

    double[] b = new double[bytes.length];
    for (int i = 0; i < bytes.length; i++) b[i] = bytes[i];
    Arrays.sort(b);
    double b1 = quantile(b, 0.25), b2 = quantile(b, 0.5), b3 = quantile(b, 0.75);
    double sizeSkew = 1 - Math.abs(bowley(b1, b2, b3));
    double sizeSteady = Math.max(0, 1 - madm(b, b2) / 32.0);
    double small = Math.max(0, 1 - b2 / 65_535.0);
    double size = (sizeSkew + sizeSteady + small) / 3;

    return new Score((timing + size) / 2, timing, size, q2, jitter, span, Math.round(b2));
  }

  /** Bowley's skew, from −1 to 1; 0 when the middle half has no spread. */
  static double bowley(double q1, double q2, double q3) {
    return q3 == q1 ? 0 : (q1 + q3 - 2 * q2) / (q3 - q1);
  }

  /** The median absolute deviation about the median. */
  static double madm(double[] sorted, double median) {
    double[] d = new double[sorted.length];
    for (int i = 0; i < sorted.length; i++) d[i] = Math.abs(sorted[i] - median);
    Arrays.sort(d);
    return quantile(d, 0.5);
  }

  /** Linear-interpolated quantile of a sorted array. */
  static double quantile(double[] sorted, double q) {
    if (sorted.length == 0) return 0;
    double pos = q * (sorted.length - 1);
    int lo = (int) Math.floor(pos), hi = (int) Math.ceil(pos);
    return sorted[lo] + (sorted[hi] - sorted[lo]) * (pos - lo);
  }
}
