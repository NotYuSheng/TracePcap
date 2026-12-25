package com.tracepcap.networkmap;

import com.tracepcap.common.exception.ResourceNotFoundException;
import com.tracepcap.config.security.CurrentActor;
import com.tracepcap.file.repository.FileRepository;
import com.tracepcap.governance.AuditLogService;
import com.tracepcap.governance.PermissionAction;
import com.tracepcap.governance.PermissionService;
import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Named arrangements of a capture's network map (#1685). The capture's map (network_map_edits)
 * stays the one working arrangement that the page, the draw.io export, the report and the next
 * snapshot read; these are saved copies, and applying one is saving it as the map (the page does
 * that through the map's own save, so Undo and the audit log work as for any edit).
 */
@Service
@RequiredArgsConstructor
public class NetworkMapArrangementService {

  private final NetworkMapArrangementRepository repo;
  private final FileRepository files;
  private final PermissionService permissionService;
  private final AuditLogService auditLog;
  private final CurrentActor currentActor;

  @Transactional(readOnly = true)
  public List<NetworkMapArrangement.Dto> list(UUID fileId) {
    requireFile(fileId);
    return repo.findByFileIdOrderByNameAsc(fileId).stream().map(e -> NetworkMapArrangement.Dto.of(e, false)).toList();
  }

  @Transactional(readOnly = true)
  public NetworkMapArrangement.Dto get(UUID fileId, UUID id) {
    return NetworkMapArrangement.Dto.of(find(fileId, id), true);
  }

  /** Saves under a name; a name already used for this capture is replaced. Whether it was new. */
  @Transactional
  public Saved save(UUID fileId, NetworkMapArrangement.SaveRequest req) {
    permissionService.require(PermissionAction.NETWORK_MAP);
    requireFile(fileId);
    String name = req.name().strip();
    var existing = repo.findByFileIdAndName(fileId, name);
    NetworkMapArrangementEntity e = existing.orElseGet(
        () -> NetworkMapArrangementEntity.builder().fileId(fileId).name(name).build());
    e.setEdits(req.edits().withoutKnown());
    e.setSavedAt(LocalDateTime.now());
    e.setSavedBy(currentActor.username());
    repo.save(e);
    auditLog.record("network-map.arrangement.save", NetworkMapEditsService.AUDIT_TARGET,
        fileId + "/" + name, null, e.getEdits());
    return new Saved(NetworkMapArrangement.Dto.of(e, false), existing.isEmpty());
  }

  @Transactional
  public void delete(UUID fileId, UUID id) {
    permissionService.require(PermissionAction.NETWORK_MAP);
    NetworkMapArrangementEntity e = find(fileId, id);
    repo.delete(e);
    auditLog.record("network-map.arrangement.delete", NetworkMapEditsService.AUDIT_TARGET,
        fileId + "/" + e.getName(), e.getEdits(), null);
  }

  /** The saved arrangement, and whether its name was new for this capture. */
  public record Saved(NetworkMapArrangement.Dto arrangement, boolean created) {}

  private NetworkMapArrangementEntity find(UUID fileId, UUID id) {
    requireFile(fileId);
    return repo.findByIdAndFileId(id, fileId)
        .orElseThrow(() -> new ResourceNotFoundException("Arrangement not found: " + id));
  }

  private void requireFile(UUID fileId) {
    if (!files.existsById(fileId)) throw new ResourceNotFoundException("File not found: " + fileId);
  }
}
