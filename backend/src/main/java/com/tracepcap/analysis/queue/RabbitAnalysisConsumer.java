package com.tracepcap.analysis.queue;

import com.tracepcap.analysis.service.AnalysisRecordService;
import com.tracepcap.analysis.service.AsyncAnalysisService;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.amqp.rabbit.annotation.RabbitListener;
import org.springframework.amqp.support.AmqpHeaders;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.messaging.handler.annotation.Header;
import org.springframework.stereotype.Component;

/**
 * Runs the analyses on the shared queue (#1391). A redelivered job is one an instance took and lost
 * (it died, or its connection did): its analysis never committed, but left an IN_PROGRESS record
 * that would make the analysis skip, so that record goes first. A finished analysis is never redone.
 */
@Slf4j
@Component
@RequiredArgsConstructor
@ConditionalOnProperty(name = "tracepcap.queue.mode", havingValue = "rabbitmq")
public class RabbitAnalysisConsumer {

  private final AsyncAnalysisService analyses;
  private final AnalysisRecordService records;

  @RabbitListener(queues = RabbitAnalysisQueue.QUEUE, containerFactory = RabbitAnalysisQueue.CONTAINER_FACTORY)
  public void analyse(String body, @Header(name = AmqpHeaders.REDELIVERED, required = false) Boolean redelivered) {
    UUID fileId = RabbitAnalysisQueue.fileId(body);
    if (Boolean.TRUE.equals(redelivered) && records.resetInterrupted(fileId)) {
      log.warn("Analysis of {} was interrupted on another instance; running it again", fileId);
    }
    analyses.analyze(fileId);
  }
}
