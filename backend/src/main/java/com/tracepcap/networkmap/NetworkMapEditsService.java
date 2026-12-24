package com.tracepcap.networkmap;

import com.tracepcap.common.exception.ResourceNotFoundException;
import com.tracepcap.config.security.CurrentActor;
import com.tracepcap.file.repository.FileRepository;
import com.tracepcap.governance.AuditLogService;
import com.tracepcap.governance.PermissionAction;
import com.tracepcap.governance.PermissionService;
import java.time.LocalDateTime;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/** Reads and saves a capture's network map edits. Saving and resetting need NETWORK_MAP; both are audited. */
@Service
@RequiredArgsConstructor
public class NetworkMapEditsService {

  static final String AUDIT_TARGET = "network-map";

  private final NetworkMapEditsRepository repo;
  private final FileRepository files;
  private final PermissionService permissionService;
  private final AuditLogService auditLog;
  private final CurrentActor currentActor;
  private final org.springframework.jdbc.core.JdbcTemplate jdbc;

  @Transactional(readOnly = true)
  public NetworkMapEditsResponse get(UUID fileId) {
    requireFile(fileId);
    return repo.findById(fileId)
        .map(e -> new NetworkMapEditsResponse(e.getEdits(), e.getUpdatedAt(), e.getUpdatedBy()))
        .or(() -> carried(fileId))
        .orElse(new NetworkMapEditsResponse(NetworkMapEdits.empty(), null, null));
  }

  /**
   * In a monitored network, a snapshot with no edits of its own shows the arrangement of the
   * nearest earlier snapshot that has one (#649): devices placed there keep their place, and new
   * ones fall into the automatic grouping. An earlier snapshot that was reset stops it.
   */
  private java.util.Optional<NetworkMapEditsResponse> carried(UUID fileId) {
    var rows = jdbc.query(
        "SELECT prev.file_id, f.file_name, prev.snapshot_order FROM network_snapshots me"
            + " JOIN network_snapshots prev ON prev.network_id = me.network_id AND prev.snapshot_order < me.snapshot_order"
            + " JOIN network_map_edits e ON e.file_id = prev.file_id"
            + " JOIN files f ON f.id = prev.file_id"
            + " WHERE me.file_id = ? ORDER BY prev.snapshot_order DESC LIMIT 1",
        (rs, i) -> new NetworkMapEditsResponse.CarriedFrom(
            rs.getObject(1, UUID.class), rs.getString(2), rs.getInt(3) + 1),
        fileId);
    if (rows.isEmpty()) return java.util.Optional.empty();
    var from = rows.get(0);
    return repo.findById(from.fileId())
        .filter(e -> !isEmpty(e.getEdits()))
        .map(e -> new NetworkMapEditsResponse(e.getEdits(), e.getUpdatedAt(), e.getUpdatedBy(), from));
  }

  private static boolean isEmpty(NetworkMapEdits e) {
    return e == null || !e.arranged();
  }

  @Transactional
  public NetworkMapEditsResponse save(UUID fileId, NetworkMapEdits edits) {
    permissionService.require(PermissionAction.NETWORK_MAP);
    requireFile(fileId);
    NetworkMapEdits before = repo.findById(fileId).map(NetworkMapEditsEntity::getEdits).orElse(null);
    NetworkMapEditsEntity saved =
        repo.save(
            NetworkMapEditsEntity.builder()
                .fileId(fileId)
                .edits(edits)
                .updatedAt(LocalDateTime.now())
                .updatedBy(currentActor.username())
                .build());
    auditLog.record("network-map.edit", AUDIT_TARGET, fileId.toString(),
        before == null ? null : before.withoutKnown(), edits.withoutKnown());
    return new NetworkMapEditsResponse(saved.getEdits(), saved.getUpdatedAt(), saved.getUpdatedBy());
  }

  /**
   * Back to the automatic map: every edit dropped. A capture that an earlier snapshot's arrangement
   * would carry into keeps an empty document, so it stays automatic (#649).
   */
  @Transactional
  public void reset(UUID fileId) {
    permissionService.require(PermissionAction.NETWORK_MAP);
    requireFile(fileId);
    NetworkMapEdits before = repo.findById(fileId).map(NetworkMapEditsEntity::getEdits).orElse(null);
    boolean wouldCarry = before == null ? carried(fileId).isPresent() : carriedInto(fileId);
    if (wouldCarry) {
      repo.save(NetworkMapEditsEntity.builder().fileId(fileId).edits(NetworkMapEdits.empty())
          .updatedAt(LocalDateTime.now()).updatedBy(currentActor.username()).build());
    } else {
      repo.findById(fileId).ifPresent(repo::delete);
    }
    if (before != null || wouldCarry) {
      auditLog.record("network-map.reset", AUDIT_TARGET, fileId.toString(),
          before == null ? null : before.withoutKnown(), null);
    }
  }

  /** Whether an earlier snapshot's arrangement would carry into this capture without its own. */
  private boolean carriedInto(UUID fileId) {
    Integer n = jdbc.queryForObject(
        "SELECT count(*) FROM network_snapshots me"
            + " JOIN network_snapshots prev ON prev.network_id = me.network_id AND prev.snapshot_order < me.snapshot_order"
            + " JOIN network_map_edits e ON e.file_id = prev.file_id WHERE me.file_id = ?",
        Integer.class, fileId);
    return n != null && n > 0;
  }

  private void requireFile(UUID fileId) {
    if (!files.existsById(fileId)) throw new ResourceNotFoundException("File not found: " + fileId);
  }
}
