package com.tracepcap.analysis.queue;

import java.util.UUID;

/**
 * Hands a capture to whatever runs analyses (#1391): this instance's thread pool by default, or a
 * queue every instance shares. The upload path calls this after its transaction commits.
 */
public interface AnalysisDispatcher {

  void dispatch(UUID fileId);
}
