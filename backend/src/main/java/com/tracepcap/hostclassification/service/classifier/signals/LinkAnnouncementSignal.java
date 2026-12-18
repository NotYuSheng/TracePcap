package com.tracepcap.hostclassification.service.classifier.signals;

import com.tracepcap.analysis.spi.ClassificationHint;
import com.tracepcap.hostclassification.service.classifier.DeviceClassificationSignal;
import com.tracepcap.hostclassification.service.classifier.HostContext;
import com.tracepcap.hostclassification.service.classifier.ScoreBoard;
import org.springframework.stereotype.Component;

/**
 * What a network device said it is over LLDP or CDP (#1459): a switch, router or access point votes
 * ROUTER, a phone IOT. The device states it, so it outweighs the MAC vendor's guess, but it is a
 * vote, not an override: a spoofed announcement can still be outvoted, and a human label wins.
 */
@Component
public class LinkAnnouncementSignal implements DeviceClassificationSignal {

  @Override
  public String name() {
    return "link-announcement";
  }

  @Override
  public void contribute(HostContext ctx, ScoreBoard board) {
    for (ClassificationHint h : ctx.announced()) {
      if (h == null || h.deviceType() == null || h.weight() <= 0) continue;
      board.add(h.deviceType(), h.weight(), h.source() + " → " + h.deviceType() + " +" + h.weight());
    }
  }
}
