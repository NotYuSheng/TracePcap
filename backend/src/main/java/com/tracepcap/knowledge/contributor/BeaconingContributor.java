package com.tracepcap.knowledge.contributor;

import com.tracepcap.common.net.Endpoints;
import com.tracepcap.common.net.IpLocality;
import com.tracepcap.common.net.ServicePorts;
import com.tracepcap.common.text.Humanize;
import com.tracepcap.knowledge.spi.CaseKnowledgeBuilder;
import com.tracepcap.knowledge.spi.EntityRef;
import com.tracepcap.knowledge.spi.Finding;
import com.tracepcap.knowledge.spi.Grade;
import com.tracepcap.knowledge.spi.KnowledgeContext;
import com.tracepcap.knowledge.spi.KnowledgeContributor;
import com.tracepcap.knowledge.spi.Severity;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Component;

/**
 * Beaconing (#375): a host that connects to one server outside the network over and over, at a
 * steady interval, moving similar small amounts each time, the way malware checks in with its C2.
 * The periodic flows are {@link BeaconAnalysis}'s, the one answer to which flows are periodic
 * (#823); this raises a finding for those outbound that also score high on RITA's timing and size
 * measures ({@link BeaconScore}) over enough connections. Updaters and telemetry check in on timers
 * too, so the answer asks for confirmation; protocols that poll by design (DNS, NTP) are skipped.
 *
 * <p>Different from {@link BeaconContributor}, which reads one long raw-TCP session's shape: this
 * reads the rhythm of many connections, TLS or not, on any port.
 */
@Component
public class BeaconingContributor implements KnowledgeContributor {

  public static final String BEACONING = "beaconing";

  /** A run needs this many connections, over at least this long, scoring at least this. */
  static final int MIN_CONNECTIONS = 10;
  static final double MIN_SPAN_SECONDS = 60;
  static final double FLAG_SCORE = 0.85;
  static final double HIGH_SCORE = 0.95;

  @Override
  public String name() {
    return "beaconing";
  }

  @Override
  public void contribute(KnowledgeContext context, CaseKnowledgeBuilder board) {
    for (BeaconAnalysis.Candidate c : BeaconAnalysis.analyse(context.conversationFacts(), context.locality())) {
      if (c.scope() != BeaconAnalysis.Scope.OUTBOUND || !IpLocality.isHostAddress(c.server())) continue;
      if (ServicePorts.isPeriodicByDesign(c.serverPort())) continue;
      BeaconScore.Score s = c.score();
      if (c.flows() < MIN_CONNECTIONS || s.spanSeconds() < MIN_SPAN_SECONDS || s.score() < FLAG_SCORE) continue;
      board.addFinding(finding(c, s));
    }
  }

  private Finding finding(BeaconAnalysis.Candidate c, BeaconScore.Score s) {
    String target = Endpoints.of(c.server(), c.serverPort());
    String summary = c.client() + " connected to " + target + " " + c.flows() + " times over "
        + Humanize.span(Math.round(s.spanSeconds() * 1000)) + ", every " + every(s)
        + ", moving about " + Humanize.bytes(s.medianBytes()) + " each time: regular, like a beacon";
    Map<String, Object> attrs = new LinkedHashMap<>();
    attrs.put("host", c.client());
    attrs.put("external", c.server());
    if (c.serverPort() != null) attrs.put("port", c.serverPort());
    attrs.put("protocols", List.copyOf(c.protocols()));
    if (c.appName() != null) attrs.put("app", c.appName());
    attrs.put("connections", c.flows());
    attrs.put("intervalSeconds", round(s.intervalSeconds()));
    attrs.put("jitterSeconds", round(s.jitterSeconds()));
    attrs.put("spanSeconds", Math.round(s.spanSeconds()));
    attrs.put("medianBytes", s.medianBytes());
    attrs.put("score", round(s.score()));
    attrs.put("timingScore", round(s.timing()));
    attrs.put("sizeScore", round(s.size()));
    return new Finding(BEACONING, summary, s.score() >= HIGH_SCORE ? Severity.HIGH : Severity.MEDIUM,
        Grade.MEASURED, name(), List.of(EntityRef.host(c.client()), EntityRef.external(c.server())),
        c.conversations().stream().map(Object::toString).toList(), attrs);
  }

  /** "~1m (± 2s)". */
  static String every(BeaconScore.Score s) {
    String interval = Humanize.span(Math.round(s.intervalSeconds() * 1000));
    if (s.jitterSeconds() < 0.5) return "~" + interval;
    return "~" + interval + " (± " + Humanize.span(Math.round(s.jitterSeconds() * 1000)) + ")";
  }

  private static double round(double v) {
    return Math.round(v * 100) / 100.0;
  }
}
