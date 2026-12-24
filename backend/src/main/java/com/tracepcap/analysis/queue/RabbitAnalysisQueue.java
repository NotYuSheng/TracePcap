package com.tracepcap.analysis.queue;

import java.util.UUID;
import lombok.extern.slf4j.Slf4j;
import org.springframework.amqp.core.AcknowledgeMode;
import org.springframework.amqp.core.Queue;
import org.springframework.amqp.core.QueueBuilder;
import org.springframework.amqp.rabbit.config.SimpleRabbitListenerContainerFactory;
import org.springframework.amqp.rabbit.connection.ConnectionFactory;
import org.springframework.amqp.rabbit.core.RabbitTemplate;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * The shared analysis queue (#1391), when tracepcap.queue.mode=rabbitmq. A capture to analyse is a
 * persistent message on a durable queue; each instance takes one job per analysis thread at a time
 * and acknowledges it once the analysis has finished, so a job an instance dies holding goes back
 * on the queue for another. A job that fails to even start lands in the dead-letter queue rather
 * than looping.
 */
@Slf4j
@Configuration
@ConditionalOnProperty(name = "tracepcap.queue.mode", havingValue = "rabbitmq")
public class RabbitAnalysisQueue {

  public static final String QUEUE = "tracepcap.analysis";
  public static final String DEAD_LETTERS = "tracepcap.analysis.dead";
  public static final String CONTAINER_FACTORY = "analysisListenerFactory";

  @Bean
  Queue analysisQueue() {
    return QueueBuilder.durable(QUEUE)
        .deadLetterExchange("")
        .deadLetterRoutingKey(DEAD_LETTERS)
        .build();
  }

  @Bean
  Queue analysisDeadLetters() {
    return QueueBuilder.durable(DEAD_LETTERS).build();
  }

  /** One job per thread, as many threads as the local pool would have had. */
  @Bean(CONTAINER_FACTORY)
  SimpleRabbitListenerContainerFactory analysisListenerFactory(ConnectionFactory connections,
      @Value("${async.core-pool-size:5}") int core, @Value("${async.max-pool-size:10}") int max) {
    SimpleRabbitListenerContainerFactory f = new SimpleRabbitListenerContainerFactory();
    f.setConnectionFactory(connections);
    f.setAcknowledgeMode(AcknowledgeMode.AUTO);
    f.setPrefetchCount(1);
    f.setConcurrentConsumers(Math.max(1, Math.min(core, max)));
    f.setMaxConcurrentConsumers(Math.max(1, max));
    // A job that throws is dead-lettered, not requeued forever.
    f.setDefaultRequeueRejected(false);
    return f;
  }

  @Bean
  AnalysisDispatcher rabbitAnalysisDispatcher(RabbitTemplate rabbit) {
    return fileId -> {
      rabbit.convertAndSend("", QUEUE, fileId.toString());
      log.info("Queued analysis of {} on {}", fileId, QUEUE);
    };
  }

  static UUID fileId(String body) {
    return UUID.fromString(body.trim());
  }
}
