package com.tracepcap.common.metrics;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.tracepcap.common.aijob.AiJobDto;
import com.tracepcap.common.aijob.AiJobService;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import java.sql.ResultSet;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowCallbackHandler;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

/** TracePcap's own metrics (#377): the analysis queue, captures, storage and AI jobs. */
class TracePcapMetricsTest {

  @Test
  void registersItsGauges_andReadsTheDatabaseOncePerWindow() throws Exception {
    ThreadPoolTaskExecutor pool = new ThreadPoolTaskExecutor();
    pool.setCorePoolSize(1);
    pool.initialize();
    JdbcTemplate jdbc = mock(JdbcTemplate.class);
    doAnswer(i -> {
      RowCallbackHandler h = i.getArgument(1);
      ResultSet rs = mock(ResultSet.class);
      when(rs.getString(1)).thenReturn("COMPLETED");
      when(rs.getLong(2)).thenReturn(11L);
      when(rs.getLong(3)).thenReturn(5_000L);
      h.processRow(rs);
      return null;
    }).when(jdbc).query(anyString(), any(RowCallbackHandler.class));
    AiJobService ai = mock(AiJobService.class);
    AiJobDto waiting = mock(AiJobDto.class);
    when(waiting.getStatus()).thenReturn("WAITING");
    when(ai.list(null, null)).thenReturn(List.of(waiting, waiting));

    SimpleMeterRegistry registry = new SimpleMeterRegistry();
    new TracePcapMetrics(pool, jdbc, ai).bindTo(registry);

    assertThat(registry.get("tracepcap.files").tag("status", "completed").gauge().value()).isEqualTo(11);
    assertThat(registry.get("tracepcap.files").tag("status", "failed").gauge().value()).isZero();
    assertThat(registry.get("tracepcap.storage.bytes").gauge().value()).isEqualTo(5_000);
    assertThat(registry.get("tracepcap.ai.jobs").tag("status", "waiting").gauge().value()).isEqualTo(2);
    assertThat(registry.get("tracepcap.analysis.queued").gauge().value()).isZero();
    verify(jdbc, times(1)).query(anyString(), any(RowCallbackHandler.class));
    pool.shutdown();
  }
}
