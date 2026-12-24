package com.tracepcap.analysis.queue;

import com.tracepcap.analysis.service.AsyncAnalysisService;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/** Analyses run on this instance's own thread pool: one instance, nothing shared (the default). */
@Component
@RequiredArgsConstructor
@ConditionalOnProperty(name = "tracepcap.queue.mode", havingValue = "local", matchIfMissing = true)
public class LocalAnalysisDispatcher implements AnalysisDispatcher {

  private final AsyncAnalysisService analyses;

  @Override
  public void dispatch(UUID fileId) {
    analyses.analyzeFileAsync(fileId);
  }
}
