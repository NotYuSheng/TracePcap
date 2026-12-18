package com.tracepcap.analysis.service;

import com.tracepcap.analysis.dto.AnalysisProgressResponse;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Service;

/**
 * In-memory, per-file live analysis progress. The analysis pipeline runs inside one long
 * transaction, so nothing it writes is visible to pollers until it commits at the very end — this
 * bean is the out-of-band channel that publishes progress <em>during</em> the run.
 *
 * <p>Ephemeral, but written through to {@link com.tracepcap.common.db.SharedState} (#1391), so a
 * poll that reaches another instance than the one analysing still sees it. Entries are cleared when the job finishes or fails, so the map stays
 * bounded by the number of concurrently-analysing files. A process restart simply drops progress
 * and the loading view falls back to its size-based estimate.
 */
@Service
public class AnalysisProgressService {

  private final ConcurrentHashMap<UUID, AnalysisProgressResponse> progressByFile =
      new ConcurrentHashMap<>();

  static final String KIND = "analysis-progress";
  /** Long enough for any analysis; a dead instance's entry goes on its own. */
  static final java.time.Duration TTL = java.time.Duration.ofHours(2);

  /** Written through for other instances (#1391); absent in tests. */
  private com.tracepcap.common.db.SharedState shared;

  @org.springframework.beans.factory.annotation.Autowired(required = false)
  void setShared(com.tracepcap.common.db.SharedState shared) {
    this.shared = shared;
  }

  /** Publishes the latest progress for a file, overwriting any previous value. */
  public void update(UUID fileId, AnalysisProgressResponse progress) {
    progressByFile.put(fileId, progress);
    if (shared != null) shared.put(KIND, fileId.toString(), progress, TTL);
  }

  /** Current progress for a file: this instance's, else whichever instance is analysing it. */
  public Optional<AnalysisProgressResponse> get(UUID fileId) {
    AnalysisProgressResponse mine = progressByFile.get(fileId);
    if (mine != null || shared == null) return Optional.ofNullable(mine);
    return shared.get(KIND, fileId.toString(), AnalysisProgressResponse.class);
  }

  /** Drops tracking for a file once its analysis has finished (success or failure). */
  public void clear(UUID fileId) {
    progressByFile.remove(fileId);
    if (shared != null) shared.remove(KIND, fileId.toString());
  }
}
