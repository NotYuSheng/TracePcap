package com.tracepcap.signatures.service;

import com.tracepcap.config.security.CurrentActor;
import com.tracepcap.governance.AuditLogService;
import com.tracepcap.governance.PermissionAction;
import com.tracepcap.governance.PermissionService;
import com.tracepcap.signatures.dto.RuleReapplyJobDto;
import jakarta.annotation.PreDestroy;
import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.context.event.ApplicationReadyEvent;
import org.springframework.context.event.EventListener;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionSynchronization;
import org.springframework.transaction.support.TransactionSynchronizationManager;

/**
 * Runs Re-apply, and the re-scoring a rule change leaves behind (#1377), in the background (#925 phase 2): one job at a time, one capture per transaction
 * (see {@link RuleSyncService#reapply}), with its progress in {@code rule_reapply_jobs}. Starting
 * one while another runs returns the running one. A job cut short by a restart is marked
 * INTERRUPTED; starting again picks up whatever is still out of date, since re-apply is
 * idempotent.
 */
@Slf4j
@Service
public class RuleReapplyJobService {

  private final JdbcTemplate jdbc;
  private final RuleSyncService sync;
  private final PermissionService permissionService;
  private final AuditLogService auditLog;
  private final CurrentActor currentActor;
  private final ExecutorService executor =
      Executors.newSingleThreadExecutor(
          r -> {
            Thread t = new Thread(r, "rule-reapply");
            t.setDaemon(true);
            return t;
          });

  public RuleReapplyJobService(
      JdbcTemplate jdbc,
      RuleSyncService sync,
      PermissionService permissionService,
      AuditLogService auditLog,
      CurrentActor currentActor) {
    this.jdbc = jdbc;
    this.sync = sync;
    this.permissionService = permissionService;
    this.auditLog = auditLog;
    this.currentActor = currentActor;
  }

  /** A started job, and whether it's one that was already running. */
  public record Started(RuleReapplyJobDto job, boolean alreadyRunning) {}

  /** Starts re-applying to one capture, or to every out-of-date one. Audited. */
  @Transactional
  public Started start(UUID fileId) {
    permissionService.require(PermissionAction.DETECTION_RULES_GLOBAL);
    Optional<RuleReapplyJobDto> running = running();
    if (running.isPresent()) return new Started(running.get(), true);

    List<UUID> targets = fileId != null ? List.of(fileId) : sync.staleFiles();
    UUID id = UUID.randomUUID();
    String actor = currentActor.username(); // the worker thread has no request to ask
    jdbc.update(
        "INSERT INTO rule_reapply_jobs (id, file_id, status, total, requested_by, created_at, kind, owner_instance)"
            + " VALUES (?, ?, 'RUNNING', ?, ?, ?, 'REAPPLY', ?)",
        id, fileId, targets.size(), actor, Timestamp.valueOf(LocalDateTime.now()), me());
    Map<String, Object> after = new LinkedHashMap<>();
    after.put("captures", targets.size());
    if (fileId != null) after.put("fileId", fileId.toString());
    auditLog.record("detection-rules.reapply", "detection-rule", fileId != null ? fileId.toString() : null, null, after);

    // Only once the job row is committed, so the worker (and a poller) can see it.
    TransactionSynchronizationManager.registerSynchronization(
        new TransactionSynchronization() {
          @Override
          public void afterCommit() {
            executor.submit(() -> run(id, "REAPPLY", targets, f -> sync.reapply(f, actor).rescore()));
          }
        });
    return new Started(get(id).orElseThrow(), false);
  }

  /**
   * Does what a rule change left to do on its captures (#1377): one job per follow-up (RECHECK,
   * RESCORE, RELABEL). Published after the change commits; queues behind a running job on the
   * same worker, so two never touch one capture at once. The rule change was already permitted
   * and audited, and each device-type change is audited as it's made.
   */
  @EventListener
  public void onRulesChanged(RuleSyncService.RulesChanged changed) {
    // Runs in the rule change's beforeCommit: the rows commit with the change, so a follow-up is
    // never lost while the change stands. The worker starts them once it has committed.
    List<Runnable> start = new java.util.ArrayList<>();
    changed.byFollowUp().forEach((what, targets) -> {
      if (targets.isEmpty()) return;
      UUID id = UUID.randomUUID();
      List<UUID> rules = what == RuleSyncService.FollowUp.RECHECK ? changed.recheckRules() : List.of();
      jdbc.update(
          "INSERT INTO rule_reapply_jobs (id, file_id, file_ids, rule_ids, status, total, requested_by, created_at, kind, owner_instance)"
              + " VALUES (?, ?, ?, ?, 'RUNNING', ?, ?, ?, ?, ?)",
          ps -> {
            ps.setObject(1, id);
            ps.setObject(2, targets.size() == 1 ? targets.get(0) : null);
            ps.setArray(3, ps.getConnection().createArrayOf("uuid", targets.toArray()));
            ps.setArray(4, ps.getConnection().createArrayOf("uuid", rules.toArray()));
            ps.setInt(5, targets.size());
            ps.setString(6, changed.actor());
            ps.setTimestamp(7, Timestamp.valueOf(LocalDateTime.now()));
            ps.setString(8, what.name());
            ps.setObject(9, me());
          });
      start.add(() -> submitFollowUp(id, targets, what, rules, changed.actor()));
    });
    TransactionSynchronizationManager.registerSynchronization(
        new TransactionSynchronization() {
          @Override
          public void afterCommit() {
            start.forEach(Runnable::run);
          }
        });
  }

  private void submitFollowUp(
      UUID id, List<UUID> targets, RuleSyncService.FollowUp what, List<UUID> rules, String actor) {
    try {
      executor.submit(() -> run(id, what.name(), targets, f -> sync.followUp(f, what, rules, actor)));
    } catch (java.util.concurrent.RejectedExecutionException e) {
      // Shutting down: leave it RUNNING, and the next start runs it again (markInterrupted).
      log.warn("Rule follow-up job {} wasn't started ({}); it runs on the next start", id, e.getMessage());
    }
  }

  public Optional<RuleReapplyJobDto> get(UUID id) {
    return jdbc.query("SELECT * FROM rule_reapply_jobs WHERE id = ?", MAPPER, id).stream().findFirst();
  }

  /** The most recent jobs, newest first. */
  public List<RuleReapplyJobDto> recent(int limit) {
    // Every running job, then the latest finished: rule edits queue jobs quickly, and a running
    // Re-apply mustn't drop out of the list behind them.
    return jdbc.query(
        "SELECT * FROM (SELECT * FROM rule_reapply_jobs WHERE status = 'RUNNING'"
            + " UNION SELECT * FROM (SELECT * FROM rule_reapply_jobs ORDER BY created_at DESC LIMIT ?) latest) j"
            + " ORDER BY created_at DESC",
        MAPPER, limit);
  }

  private Optional<RuleReapplyJobDto> running() {
    return jdbc.query("SELECT * FROM rule_reapply_jobs WHERE status = 'RUNNING' AND kind = 'REAPPLY' ORDER BY created_at DESC LIMIT 1", MAPPER)
        .stream()
        .findFirst();
  }

  /** How many device-type changes a job lists in its result; the count is always exact. */
  static final int MAX_LISTED_CHANGES = 100;

  void run(
      UUID jobId,
      String kind,
      List<UUID> targets,
      java.util.function.Function<UUID, com.tracepcap.analysis.spi.RuleVoteRescorer.Outcome> step) {
    int done = 0, failed = 0, reclassified = 0, staleLabels = 0;
    List<Map<String, Object>> changes = new java.util.ArrayList<>();
    String lastError = null;
    for (UUID fileId : targets) {
      try {
        var rescore = step.apply(fileId);
        done++;
        // Device types re-scored from the rules' votes (#925): listed in the job's result.
        reclassified += rescore.changed();
        staleLabels += rescore.staleLabels();
        for (var c : rescore.changes()) {
          if (changes.size() >= MAX_LISTED_CHANGES) break;
          Map<String, Object> row = new LinkedHashMap<>();
          row.put("fileId", c.fileId().toString());
          row.put("ip", c.ip());
          row.put("from", c.from());
          row.put("to", c.to());
          row.put("rules", c.rules());
          changes.add(row);
        }
      } catch (Exception e) {
        failed++;
        lastError = fileId + ": " + e.getMessage();
        log.warn("{} job {} failed for capture {}: {}", kind, jobId, fileId, e.getMessage());
      }
      jdbc.update(
          "UPDATE rule_reapply_jobs SET done = ?, failed = ?, reclassified_count = ?, stale_labels_count = ?,"
              + " reclassified = ?::jsonb WHERE id = ?",
          done, failed, reclassified, staleLabels, json(changes), jobId);
    }
    String status = failed > 0 && done == 0 ? "FAILED" : "DONE";
    jdbc.update(
        "UPDATE rule_reapply_jobs SET status = ?, error = ?, finished_at = ? WHERE id = ?",
        status, lastError, Timestamp.valueOf(LocalDateTime.now()), jobId);
    log.info("{} job {} {}: {} capture(s) done, {} failed", kind, jobId, status.toLowerCase(), done, failed);
  }

  /**
   * A job can't survive a restart. A Re-apply left RUNNING is marked INTERRUPTED: starting it again
   * finds whatever is still out of date. A rule change's follow-up is run again from its captures,
   * since nothing else would find them (#1377): a rule switched off or deleted leaves no rule out
   * of date. Each follow-up is idempotent.
   */
  @EventListener(ApplicationReadyEvent.class)
  public void markInterrupted() {
    if (clusterLock != null) clusterLock.runAlone("orphaned-rule-jobs", this::recoverOrphans);
    else recoverOrphans();
  }

  /**
   * A peer can stop while this instance runs on (#1391): its jobs are found here too, on one
   * instance, not only when something restarts.
   */
  @org.springframework.scheduling.annotation.Scheduled(fixedDelay = 120_000, initialDelay = 120_000)
  public void recoverOrphanedJobs() {
    if (clusterLock != null) clusterLock.runAlone("orphaned-rule-jobs", this::recoverOrphans);
  }

  /** Jobs left RUNNING by an instance that's gone (or by one before owners were recorded). */
  private static final String ORPHANED = " status = 'RUNNING' AND (owner_instance IS NULL OR NOT (owner_instance = ANY (CAST(? AS uuid[]))))";

  private void recoverOrphans() {
    String alive = aliveArray();
    int n =
        jdbc.update(
            "UPDATE rule_reapply_jobs SET status = 'INTERRUPTED', finished_at = ?"
                + " WHERE kind = 'REAPPLY' AND" + ORPHANED,
            Timestamp.valueOf(LocalDateTime.now()), alive);
    if (n > 0) log.warn("{} re-apply job(s) were interrupted by a restart; start Re-apply again to finish", n);
    for (RuleReapplyJobDto job :
        jdbc.query("SELECT * FROM rule_reapply_jobs WHERE kind <> 'REAPPLY' AND" + ORPHANED + " ORDER BY created_at",
            MAPPER, alive)) {
      List<UUID> targets = job.getFileIds() != null ? job.getFileIds() : List.of();
      // Claimed by this instance, so no other one runs it again too.
      int claimed = jdbc.update(
          "UPDATE rule_reapply_jobs SET done = 0, failed = 0, reclassified_count = 0, stale_labels_count = 0,"
              + " reclassified = NULL, owner_instance = ? WHERE id = ? AND" + ORPHANED,
          me(), job.getId(), alive);
      if (claimed == 0) continue;
      log.warn("Rule follow-up job {} was cut short by a restart; running it again on {} capture(s)", job.getId(), targets.size());
      submitFollowUp(
          job.getId(), targets, RuleSyncService.FollowUp.valueOf(job.getKind()), ruleIds(job.getId()), job.getRequestedBy());
    }
  }

  // ── Which instance runs a job (#1391); absent in tests: one instance, as before. ──

  private com.tracepcap.common.db.InstanceRegistry instances;
  private com.tracepcap.common.db.ClusterLock clusterLock;

  @org.springframework.beans.factory.annotation.Autowired(required = false)
  void setInstances(com.tracepcap.common.db.InstanceRegistry instances, com.tracepcap.common.db.ClusterLock clusterLock) {
    this.instances = instances;
    this.clusterLock = clusterLock;
  }

  private UUID me() {
    return instances != null ? instances.id() : null;
  }

  /** The live instances, as a Postgres {@code uuid[]} literal. */
  private String aliveArray() {
    java.util.Set<UUID> alive = instances != null ? instances.alive() : java.util.Set.of();
    return "{" + String.join(",", alive.stream().map(UUID::toString).toList()) + "}";
  }

  @PreDestroy
  void shutdown() {
    executor.shutdownNow();
  }

  private static final com.fasterxml.jackson.databind.ObjectMapper JSON = new com.fasterxml.jackson.databind.ObjectMapper();

  private static String json(Object o) {
    try {
      return JSON.writeValueAsString(o);
    } catch (Exception e) {
      return "[]";
    }
  }

  private List<UUID> ruleIds(UUID jobId) {
    List<UUID> ids =
        jdbc.query("SELECT rule_ids FROM rule_reapply_jobs WHERE id = ?", (rs, i) -> uuids(rs.getArray(1)), jobId)
            .stream().findFirst().orElse(null);
    return ids != null ? ids : List.of();
  }

  private static List<UUID> uuids(java.sql.Array a) throws java.sql.SQLException {
    if (a == null) return null;
    Object[] values = (Object[]) a.getArray();
    List<UUID> out = new java.util.ArrayList<>(values.length);
    for (Object v : values) out.add(v instanceof UUID u ? u : UUID.fromString(v.toString()));
    return out;
  }

  @SuppressWarnings("unchecked")
  private static List<Map<String, Object>> parseChanges(String raw) {
    if (raw == null || raw.isBlank()) return List.of();
    try {
      return JSON.readValue(raw, List.class);
    } catch (Exception e) {
      return List.of();
    }
  }

  private static final RowMapper<RuleReapplyJobDto> MAPPER =
      (rs, i) ->
          RuleReapplyJobDto.builder()
              .id(rs.getObject("id", UUID.class))
              .kind(rs.getString("kind"))
              .fileId(rs.getObject("file_id", UUID.class))
              .fileIds(uuids(rs.getArray("file_ids")))
              .status(rs.getString("status"))
              .total(rs.getInt("total"))
              .done(rs.getInt("done"))
              .failed(rs.getInt("failed"))
              .error(rs.getString("error"))
              .requestedBy(rs.getString("requested_by"))
              .reclassifiedCount(rs.getInt("reclassified_count"))
              .staleLabelsCount(rs.getInt("stale_labels_count"))
              .reclassified(parseChanges(rs.getString("reclassified")))
              .createdAt(rs.getTimestamp("created_at").toLocalDateTime())
              .finishedAt(rs.getTimestamp("finished_at") == null ? null : rs.getTimestamp("finished_at").toLocalDateTime())
              .build();
}
