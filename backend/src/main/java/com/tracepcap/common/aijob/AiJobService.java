package com.tracepcap.common.aijob;

import com.tracepcap.common.exception.ContextLengthExceededException;
import com.tracepcap.common.exception.ForbiddenException;
import com.tracepcap.common.exception.LlmException;
import com.tracepcap.common.exception.ResourceNotFoundException;
import com.tracepcap.config.security.CurrentActor;
import jakarta.annotation.PreDestroy;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

/**
 * AI work that takes the model minutes (a story, a network's insights) runs here, in the
 * background, one job at a time: a local server answers one request at a time, so sending it
 * several only makes each slower. A job is created at once and checked on; it outlives the page
 * that asked for it, and asking again for the same thing while it waits returns that job.
 *
 * <p>The capture chat isn't queued here: a question someone is waiting on goes straight to the
 * model. Jobs live in memory and are kept for {@link #KEEP} once finished; a restart drops them.
 */
@Slf4j
@Service
public class AiJobService {

  static final Duration KEEP = Duration.ofMinutes(30);
  /** How many finished runs of a kind its typical time is taken from. */
  private static final int TYPICAL_OF = 5;

  private final CurrentActor actor;
  private final Clock clock;
  private final ExecutorService worker;
  private final Map<UUID, Job> jobs = new ConcurrentHashMap<>();
  /** Who may cancel others' jobs; without one (tests), only admins. */
  private AiJobCancelGate cancelGate;
  private final Map<String, Deque<Long>> recentMs = new ConcurrentHashMap<>();

  @Autowired
  public AiJobService(CurrentActor actor) {
    this(actor, Clock.systemUTC(), Executors.newSingleThreadExecutor(r -> {
      Thread t = new Thread(r, "ai-job");
      t.setDaemon(true);
      return t;
    }));
  }

  AiJobService(CurrentActor actor, Clock clock, ExecutorService worker) {
    this.actor = actor;
    this.clock = clock;
    this.worker = worker;
  }

  @PreDestroy
  void stop() {
    worker.shutdownNow();
    if (renewer != null) renewer.shutdownNow();
  }

  /** Someone asked for it. */
  public AiJobDto submit(String kind, UUID subjectId, String subjectName, Callable<?> work) {
    return submit(kind, subjectId, subjectName, "USER", work);
  }

  /**
   * Queues the work, or returns the job already waiting or running for the same kind and subject.
   * {@code trigger} is {@code USER} or {@code UPLOAD}.
   */
  public AiJobDto submit(
      String kind, UUID subjectId, String subjectName, String trigger, Callable<?> work) {
    return queue(kind, subjectId, null, subjectName, trigger, work);
  }

  /**
   * As {@link #submit}, for something finer than a capture or network: one host on a capture, one
   * subnet, one conversation. {@code subjectKey} tells such jobs apart (e.g. {@code IP:10.0.0.5});
   * {@code subjectId} is where the answer lands, or null.
   */
  public AiJobDto submitFor(
      String kind, UUID subjectId, String subjectKey, String subjectName, Callable<?> work) {
    return queue(kind, subjectId, subjectKey, subjectName, "USER", work);
  }

  /**
   * Records work that needed no model time (a cached answer): a job that is already DONE, so
   * callers check on every kind of request the same way, and it never waits in line.
   */
  public synchronized AiJobDto finished(
      String kind, UUID subjectId, String subjectKey, String subjectName, Object result) {
    evictOld();
    Job job = new Job(UUID.randomUUID(), kind, subjectId, subjectKey, subjectName, "USER", actor.username(), now());
    job.startedAt = job.createdAt;
    job.finishedAt = job.createdAt;
    job.result = result;
    job.status = "DONE";
    jobs.put(job.id, job);
    publish(job);
    return toDto(job, true);
  }

  private synchronized AiJobDto queue(
      String kind, UUID subjectId, String subjectKey, String subjectName, String trigger, Callable<?> work) {
    evictOld();
    for (Job j : jobs.values()) {
      if (j.active() && j.kind.equals(kind) && Objects.equals(j.subjectId, subjectId)
          && Objects.equals(j.subjectKey, subjectKey)) {
        return toDto(j, true);
      }
    }
    for (AiJobDto d : elsewhere()) {
      if (active(d) && d.getKind().equals(kind) && Objects.equals(d.getSubjectId(), subjectId)
          && Objects.equals(d.getSubjectKey(), subjectKey)) {
        return d; // waiting or running on another instance: one answer, not two
      }
    }
    Job job = new Job(UUID.randomUUID(), kind, subjectId, subjectKey, subjectName, trigger, actor.username(), now());
    jobs.put(job.id, job);
    publish(job);
    job.future = worker.submit(() -> run(job, work));
    log.info("AI job {} queued: {} for {} {} ({})", job.id, kind, subjectId, subjectKey, trigger);
    return toDto(job, true);
  }

  public AiJobDto get(UUID id) {
    Job local = jobs.get(id);
    if (local == null && shared != null) {
      var there = shared.get(SHARED_KIND, id.toString(), AiJobDto.class);
      if (there.isPresent()) return there.get();
    }
    return toDto(find(id), true);
  }

  /** Waiting and running jobs, then the ones finished in the last 30 minutes, newest first. */
  public List<AiJobDto> list(String kind, UUID subjectId) {
    return list(kind, subjectId, null);
  }

  /** As above, narrowed to one {@code subjectKey} when given. */
  public List<AiJobDto> list(String kind, UUID subjectId, String subjectKey) {
    evictOld();
    return jobs.values().stream()
        .filter(j -> kind == null || j.kind.equals(kind))
        .filter(j -> subjectId == null || subjectId.equals(j.subjectId))
        .filter(j -> subjectKey == null || subjectKey.equals(j.subjectKey))
        .sorted(Comparator.comparing((Job j) -> !j.active()).thenComparing(j -> j.createdAt))
        .map(j -> toDto(j, false))
        .collect(java.util.stream.Collectors.collectingAndThen(java.util.stream.Collectors.toList(), mine -> {
          List<AiJobDto> all = new ArrayList<>(mine);
          for (AiJobDto d : elsewhere()) {
            if ((kind == null || d.getKind().equals(kind)) && (subjectId == null || subjectId.equals(d.getSubjectId()))
                && (subjectKey == null || subjectKey.equals(d.getSubjectKey()))) {
              all.add(d.toBuilder().result(null).build());
            }
          }
          if (all.size() == mine.size()) return mine;
          all.sort(Comparator.comparing((AiJobDto d) -> !active(d)).thenComparing(AiJobDto::getCreatedAt,
              Comparator.nullsLast(Comparator.naturalOrder())));
          return List.copyOf(all);
        }));
  }

  @org.springframework.beans.factory.annotation.Autowired(required = false)
  void setCancelGate(AiJobCancelGate cancelGate) {
    this.cancelGate = cancelGate;
  }

  // ── Across instances (#1391) ─────────────────────────────────────────────────────────────────
  // Each instance runs the jobs it was asked for, but every job is written through to the shared
  // state so a listing or a poll on any instance sees it, and the model runs one job at a time
  // across them all, under a database lock. Absent in tests: one instance, as before.

  static final String SHARED_KIND = "ai-job";
  static final String CANCEL_KIND = "ai-job-cancel";
  static final String MODEL_LOCK = "ai-model";

  private com.tracepcap.common.db.SharedState shared;
  private com.tracepcap.common.db.ClusterLock modelLock;

  /**
   * How long a waiting or running job's shared copy lasts unless this instance renews it: if the
   * instance dies, its jobs drop out of every listing within this, rather than blocking asking
   * again for the same subject until they'd have expired.
   */
  static final Duration ACTIVE_TTL = Duration.ofMinutes(3);
  private static final Duration RENEW_EVERY = Duration.ofMinutes(1);
  private java.util.concurrent.ScheduledExecutorService renewer;

  @org.springframework.beans.factory.annotation.Autowired(required = false)
  void setShared(com.tracepcap.common.db.SharedState shared) {
    this.shared = shared;
    renewer = Executors.newSingleThreadScheduledExecutor(r -> {
      Thread t = new Thread(r, "ai-job-renew");
      t.setDaemon(true);
      return t;
    });
    renewer.scheduleAtFixedRate(this::renewActive, RENEW_EVERY.toSeconds(), RENEW_EVERY.toSeconds(),
        java.util.concurrent.TimeUnit.SECONDS);
  }

  private void renewActive() {
    try {
      for (Job j : jobs.values()) {
        if (j.active()) publish(j);
      }
    } catch (RuntimeException e) {
      log.warn("Couldn't renew shared AI jobs: {}", e.getMessage());
    }
  }

  @org.springframework.beans.factory.annotation.Autowired(required = false)
  void setModelLock(com.tracepcap.common.db.ClusterLock modelLock) {
    this.modelLock = modelLock;
  }

  private void publish(Job job) {
    if (shared != null) {
      shared.put(SHARED_KIND, job.id.toString(), toDto(job, true), job.active() ? ACTIVE_TTL : KEEP);
    }
  }

  /** Jobs other instances hold, as they last wrote them. */
  private List<AiJobDto> elsewhere() {
    if (shared == null) return List.of();
    return shared.list(SHARED_KIND, AiJobDto.class).stream().filter(d -> !jobs.containsKey(d.getId())).toList();
  }

  private static boolean active(AiJobDto d) {
    return "WAITING".equals(d.getStatus()) || "RUNNING".equals(d.getStatus());
  }

  /**
   * Takes a waiting job out of line. A running one can't be stopped: the model is already
   * answering, and its answer is saved like any other.
   */
  public synchronized AiJobDto cancel(UUID id) {
    if (!jobs.containsKey(id) && shared != null) {
      AiJobDto there = shared.get(SHARED_KIND, id.toString(), AiJobDto.class)
          .orElseThrow(() -> new ResourceNotFoundException("No such AI job (finished ones are kept 30 minutes): " + id));
      boolean mayCancelOthers = cancelGate != null ? cancelGate.mayCancelOthers() : actor.isAdmin();
      if (!mayCancelOthers && !actor.username().equals(there.getRequestedBy())) {
        throw new ForbiddenException(
            "Only whoever asked for this, or someone whose role may cancel others' AI work, can cancel it.");
      }
      if (!"WAITING".equals(there.getStatus())) {
        throw new IllegalArgumentException("RUNNING".equals(there.getStatus())
            ? "It's already running, so it can't be cancelled; it finishes on its own."
            : "It has already finished.");
      }
      // The instance holding it checks this before it runs the job.
      shared.put(CANCEL_KIND, id.toString(), Boolean.TRUE, KEEP);
      log.info("AI job {} on another instance: cancel requested", id);
      return there.toBuilder().status("CANCELLED").finishedAt(now()).build();
    }
    Job job = find(id);
    boolean mayCancelOthers = cancelGate != null ? cancelGate.mayCancelOthers() : actor.isAdmin();
    if (!mayCancelOthers && !job.requestedBy.equals(actor.username())) {
      throw new ForbiddenException(
          "Only whoever asked for this, or someone whose role may cancel others' AI work, can cancel it.");
    }
    if (!"WAITING".equals(job.status)) {
      throw new IllegalArgumentException(
          "RUNNING".equals(job.status)
              ? "It's already running, so it can't be cancelled; it finishes on its own."
              : "It has already finished.");
    }
    job.future.cancel(false);
    job.status = "CANCELLED";
    job.finishedAt = now();
    publish(job);
    log.info("AI job {} cancelled", id);
    return toDto(job, true);
  }

  private void run(Job job, Callable<?> work) {
    if (modelLock == null) {
      runNow(job, work);
      return;
    }
    // One model job at a time across instances: it waits here, still WAITING, for its turn.
    try {
      modelLock.runExclusively(MODEL_LOCK, () -> {
        runNow(job, work);
        return null;
      });
    } catch (Exception e) {
      // No lock (the database is away): run anyway, as one instance would.
      log.warn("AI job {}: couldn't take the model lock ({}); running without it", job.id, e.getMessage());
      runNow(job, work);
    }
  }

  private void runNow(Job job, Callable<?> work) {
    synchronized (this) {
      if (!"WAITING".equals(job.status)) return;
      if (cancelledElsewhere(job)) {
        job.status = "CANCELLED";
        job.finishedAt = now();
        publish(job);
        log.info("AI job {} cancelled from another instance", job.id);
        return;
      }
      job.status = "RUNNING";
      job.startedAt = now();
    }
    publish(job);
    try {
      job.result = work.call();
      job.status = "DONE";
      job.finishedAt = now();
      remember(job.kind, Duration.between(job.startedAt, job.finishedAt).toMillis());
      log.info("AI job {} done: {} for {}", job.id, job.kind, job.subjectId);
    } catch (Exception e) {
      job.error = errorOf(e);
      job.status = "FAILED";
      job.finishedAt = now();
      log.warn("AI job {} failed: {} for {}: {}", job.id, job.kind, job.subjectId, e.getMessage());
    }
    publish(job);
  }

  private boolean cancelledElsewhere(Job job) {
    return shared != null && shared.get(CANCEL_KIND, job.id.toString(), Boolean.class).orElse(false);
  }

  private static AiJobDto.AiJobError errorOf(Exception e) {
    var b = AiJobDto.AiJobError.builder()
        .message(e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName());
    if (e instanceof ContextLengthExceededException c) {
      b.errorCode("CONTEXT_LENGTH_EXCEEDED")
          .promptText(c.getPrompt())
          .promptTokens(c.getPromptTokens())
          .contextLength(c.getContextLength());
    } else if (e instanceof LlmException l && l.getErrorCode() != null) {
      b.errorCode(l.getErrorCode().name());
    }
    return b.build();
  }

  private void remember(String kind, long ms) {
    Deque<Long> d = recentMs.computeIfAbsent(kind, k -> new ArrayDeque<>());
    synchronized (d) {
      d.addLast(ms);
      while (d.size() > TYPICAL_OF) d.removeFirst();
    }
  }

  private Long typicalMs(String kind) {
    Deque<Long> d = recentMs.get(kind);
    if (d == null) return null;
    List<Long> s;
    synchronized (d) {
      if (d.isEmpty()) return null;
      s = new ArrayList<>(d);
    }
    s.sort(null);
    return s.get(s.size() / 2);
  }

  private synchronized Integer position(Job job) {
    if (!"WAITING".equals(job.status)) return null;
    int ahead = 1;
    for (Job j : jobs.values()) {
      if ("WAITING".equals(j.status) && j.createdAt.isBefore(job.createdAt)) ahead++;
    }
    return ahead;
  }

  private Job find(UUID id) {
    Job job = jobs.get(id);
    if (job == null) throw new ResourceNotFoundException("No such AI job (finished ones are kept 30 minutes): " + id);
    return job;
  }

  private void evictOld() {
    Instant cutoff = now().minus(KEEP);
    jobs.values().removeIf(j -> j.finishedAt != null && j.finishedAt.isBefore(cutoff));
  }

  private Instant now() {
    return clock.instant();
  }

  private AiJobDto toDto(Job j, boolean full) {
    return AiJobDto.builder()
        .id(j.id).kind(j.kind).subjectId(j.subjectId).subjectKey(j.subjectKey).subjectName(j.subjectName)
        .trigger(j.trigger).requestedBy(j.requestedBy).status(j.status).position(position(j))
        .createdAt(j.createdAt).startedAt(j.startedAt).finishedAt(j.finishedAt)
        .typicalMs(typicalMs(j.kind))
        .result(full ? j.result : null)
        .error(j.error == null ? null : full ? j.error : AiJobDto.AiJobError.builder()
            .message(j.error.getMessage()).errorCode(j.error.getErrorCode()).build())
        .build();
  }

  private static final class Job {
    final UUID id;
    final String kind;
    final UUID subjectId;
    final String subjectKey;
    final String subjectName;
    final String trigger;
    final String requestedBy;
    final Instant createdAt;
    volatile String status = "WAITING";
    volatile Instant startedAt;
    volatile Instant finishedAt;
    volatile Object result;
    volatile AiJobDto.AiJobError error;
    volatile Future<?> future;

    Job(UUID id, String kind, UUID subjectId, String subjectKey, String subjectName, String trigger,
        String requestedBy, Instant createdAt) {
      this.id = id;
      this.kind = kind;
      this.subjectId = subjectId;
      this.subjectKey = subjectKey;
      this.subjectName = subjectName;
      this.trigger = trigger;
      this.requestedBy = requestedBy;
      this.createdAt = createdAt;
    }

    boolean active() {
      return "WAITING".equals(status) || "RUNNING".equals(status);
    }
  }
}
