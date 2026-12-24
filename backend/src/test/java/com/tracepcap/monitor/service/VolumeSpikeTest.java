package com.tracepcap.monitor.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.tracepcap.common.net.LocalityRules;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity.Severity;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Volume baselining (#429): a host against the median of its earlier captures. */
class VolumeSpikeTest {

  private static HostVolumes.Volume v(long sent, long received) {
    return new HostVolumes.Volume(sent, received, 10);
  }

  private static final long MB = 1_048_576;

  @Test
  void theUsualIsTheMedianOfTheCapturesItsIn() {
    var earlier = List.<Map<String, HostVolumes.Volume>>of(
        Map.of("10.0.0.5", v(100, 900)), Map.of(), Map.of("10.0.0.5", v(300, 700)), Map.of("10.0.0.5", v(200, 10_000)));
    var usual = VolumeBaseline.of("10.0.0.5", earlier);
    assertThat(usual.sent()).isEqualTo(200);
    assertThat(usual.total()).isEqualTo(1_000);
    assertThat(usual.captures()).isEqualTo(3);
    assertThat(VolumeBaseline.of("10.0.0.5", earlier.subList(0, 2))).as("one capture isn't a usual").isNull();
  }

  @Test
  void sentFarAboveItsUsualIsAWarning_totalOnlyIsInfo_smallOrOutsideIsNothing() {
    var earlier = List.of(
        Map.of("10.0.0.5", v(MB, MB), "10.0.0.6", v(MB, MB), "10.0.0.7", v(10, 10), "8.8.8.8", v(MB, MB)),
        Map.of("10.0.0.5", v(MB, MB), "10.0.0.6", v(MB, MB), "10.0.0.7", v(10, 10), "8.8.8.8", v(MB, MB)));
    var now = Map.of(
        "10.0.0.5", v(20 * MB, MB),        // an upload: the exfiltration lens
        "10.0.0.6", v(MB, 30 * MB),        // a big download
        "10.0.0.7", v(1_000, 1_000),       // 100x, but a few KB
        "8.8.8.8", v(50 * MB, 50 * MB),    // outside the network
        "10.0.0.9", v(90 * MB, 90 * MB));  // no usual yet
    var wanted = VolumeEventStore.wanted(now, earlier, LocalityRules.RFC_ONLY, 5, MB);
    assertThat(wanted).containsOnlyKeys("10.0.0.5", "10.0.0.6");
    assertThat(wanted.get("10.0.0.5").severity()).isEqualTo(Severity.WARNING);
    assertThat(wanted.get("10.0.0.5").newValue()).containsEntry("lens", "sent").containsEntry("ratio", 20.0);
    assertThat((String) wanted.get("10.0.0.5").newValue().get("summary")).contains("20×");
    assertThat(wanted.get("10.0.0.6").severity()).isEqualTo(Severity.INFO);
    assertThat(VolumeEventStore.wanted(now, earlier, LocalityRules.RFC_ONLY, 18, MB)).as("15.5× is under 18×").containsOnlyKeys("10.0.0.5");
    assertThat(VolumeEventStore.wanted(now, earlier, LocalityRules.RFC_ONLY, 25, MB)).isEmpty();
  }
}
