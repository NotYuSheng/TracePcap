package com.tracepcap.knowledge.contributor;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Random;
import org.junit.jupiter.api.Test;

/** RITA's measures (#375): a timer scores near 1, people near nothing. */
class BeaconScoreTest {

  @Test
  void aTimerScoresHigh_peopleLow() {
    double[] timer = new double[40];
    long[] same = new long[40];
    for (int i = 0; i < 40; i++) {
      timer[i] = i * 30.0;
      same[i] = 240;
    }
    assertThat(BeaconScore.of(timer, same).score()).isGreaterThan(0.98);

    Random r = new Random(3);
    double[] people = new double[40];
    long[] varied = new long[40];
    double t = 0;
    for (int i = 0; i < 40; i++) {
      t += -Math.log(1 - r.nextDouble()) * 30;
      people[i] = t;
      varied[i] = 1_000 + r.nextInt(500_000);
    }
    assertThat(BeaconScore.of(people, varied).score()).isLessThan(0.6);
  }

  @Test
  void missedCheckInsLowerTheScore() {
    double[] gaps = {0, 30, 60, 90, 120, 600, 630, 660, 690, 720};
    long[] same = new long[gaps.length];
    java.util.Arrays.fill(same, 240);
    var s = BeaconScore.of(gaps, same);
    assertThat(s.timing()).isLessThan(BeaconScore.of(new double[] {0, 30, 60, 90, 120, 150, 180, 210, 240, 270}, same).timing());
  }

  @Test
  void theMeasures() {
    assertThat(BeaconScore.quantile(new double[] {1, 2, 3, 4}, 0.5)).isEqualTo(2.5);
    assertThat(BeaconScore.bowley(1, 2, 3)).isZero();
    assertThat(BeaconScore.madm(new double[] {1, 2, 3, 4, 100}, 3)).isEqualTo(1);
  }
}
