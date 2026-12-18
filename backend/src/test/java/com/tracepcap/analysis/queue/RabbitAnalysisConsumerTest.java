package com.tracepcap.analysis.queue;

import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.tracepcap.analysis.service.AnalysisRecordService;
import com.tracepcap.analysis.service.AsyncAnalysisService;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;
import org.mockito.Mockito;

/** A job from the shared queue (#1391): a redelivered one first clears what the lost run left. */
class RabbitAnalysisConsumerTest {

  private final AsyncAnalysisService analyses = mock(AsyncAnalysisService.class);
  private final AnalysisRecordService records = mock(AnalysisRecordService.class);
  private final RabbitAnalysisConsumer consumer = new RabbitAnalysisConsumer(analyses, records);

  @Test
  void aFirstDeliveryJustAnalyses() {
    UUID f = UUID.randomUUID();
    consumer.analyse(f.toString(), false);
    verify(records, never()).resetInterrupted(f);
    verify(analyses).analyze(f);
  }

  @Test
  void aRedeliveryClearsTheInterruptedRecordThenAnalyses() {
    UUID f = UUID.randomUUID();
    when(records.resetInterrupted(f)).thenReturn(true);
    consumer.analyse(" " + f + "\n", true);
    InOrder order = Mockito.inOrder(records, analyses);
    order.verify(records).resetInterrupted(f);
    order.verify(analyses).analyze(f);
  }
}
