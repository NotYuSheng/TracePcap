package com.tracepcap.monitor.controller;

import com.tracepcap.governance.PermissionService;
import com.tracepcap.governance.PermissionAction;
import com.tracepcap.monitor.dto.ChangeEventDto;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity.ChangeType;
import com.tracepcap.monitor.entity.NetworkChangeEventEntity.Severity;
import com.tracepcap.monitor.repository.NetworkChangeEventRepository;
import com.tracepcap.monitor.service.NetworkDeviceService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.stream.Collectors;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

@Slf4j
@RestController
@RequestMapping("/monitor/networks/{networkId}/changes")
@RequiredArgsConstructor
@Tag(name = "Monitor Change Events", description = "Detected drift events for a monitored network")
public class ChangeEventController {

  private final PermissionService permissionService;

  private final NetworkChangeEventRepository changeEventRepository;

  private final NetworkDeviceService devices;

  @GetMapping
  @org.springframework.transaction.annotation.Transactional(readOnly = true)
  @Operation(
      summary = "List change events, optionally filtered by type, severity and time",
      description = "from / to (ISO-8601 instants, either optional) keep the changes a capture"
          + " starting in that window brought (#359), by its start time as set by hand if it was.")
  public List<ChangeEventDto> listChanges(
      @PathVariable UUID networkId,
      @RequestParam Optional<String> changeType,
      @RequestParam Optional<String> severity,
      @RequestParam Optional<java.time.Instant> from,
      @RequestParam Optional<java.time.Instant> to) {

    ChangeType ct =
        changeType.filter(s -> !s.isBlank()).map(s -> ChangeType.valueOf(s.toUpperCase())).orElse(null);
    Severity sv =
        severity.filter(s -> !s.isBlank()).map(s -> Severity.valueOf(s.toUpperCase())).orElse(null);

    List<com.tracepcap.monitor.entity.NetworkChangeEventEntity> found =
        changeEventRepository.findFiltered(networkId, ct, sv);
    if (from.isPresent() || to.isPresent()) {
      java.time.LocalDateTime lo = from.map(com.tracepcap.common.time.ServerTime::of).orElse(null);
      java.time.LocalDateTime hi = to.map(com.tracepcap.common.time.ServerTime::of).orElse(null);
      found = found.stream().filter(e -> {
        java.time.LocalDateTime at = e.getToSnapshot() == null ? null : e.getToSnapshot().effectiveStartTime();
        return at != null && (lo == null || !at.isBefore(lo)) && (hi == null || !at.isAfter(hi));
      }).toList();
    }
    NetworkDeviceService.DeviceNames names = found.isEmpty() ? NetworkDeviceService.DeviceNames.NONE : names(networkId);
    return found.stream().map(e -> toDto(e, names)).collect(Collectors.toList());
  }

  @PatchMapping("/{eventId}")
  @org.springframework.transaction.annotation.Transactional
  @Operation(
      summary = "Update a change event's reviewed flag or notes",
      description = "With notes, send the editVersion you loaded: if someone else saved the notes since, 409 STALE_EDIT.")
  public ResponseEntity<ChangeEventDto> patchEvent(
      @PathVariable UUID networkId,
      @PathVariable UUID eventId,
      @RequestBody Map<String, Object> body) {
    permissionService.require(PermissionAction.NETWORK_CAPTURES);

    return changeEventRepository.findForEdit(eventId)
        .filter(e -> e.getNetwork().getId().equals(networkId))
        .map(e -> {
          // Notes are prose someone wrote: a stale save would lose another's. The reviewed tick is
          // idempotent, so it neither checks nor bumps (#444).
          if (body.containsKey("notes")) {
            Object v = body.get("editVersion");
            com.tracepcap.common.exception.StaleEditException.check(
                e.getEditVersion(), v instanceof Number n ? n.longValue() : null, "change's notes");
            e.setEditVersion(e.getEditVersion() + 1);
          }
          if (body.containsKey("reviewed")) {
            e.setReviewed(Boolean.TRUE.equals(body.get("reviewed")));
          }
          if (body.containsKey("notes")) {
            Object n = body.get("notes");
            e.setNotes(n instanceof String s && !s.isBlank() ? s : null);
          }
          return ResponseEntity.ok(toDto(changeEventRepository.save(e), names(networkId)));
        })
        .orElse(ResponseEntity.notFound().build());
  }

  /** Device names are a label: a capture that won't read leaves the events unnamed, not failing. */
  private NetworkDeviceService.DeviceNames names(UUID networkId) {
    try {
      return devices.names(networkId);
    } catch (RuntimeException ex) {
      log.warn("Couldn't name the devices on network {}'s changes: {}", networkId, ex.toString());
      return NetworkDeviceService.DeviceNames.NONE;
    }
  }

  private ChangeEventDto toDto(
      com.tracepcap.monitor.entity.NetworkChangeEventEntity e, NetworkDeviceService.DeviceNames names) {
    return ChangeEventDto.builder()
        .id(e.getId())
        .editVersion(e.getEditVersion())
        .networkId(e.getNetwork().getId())
        .fromSnapshotId(e.getFromSnapshot() != null ? e.getFromSnapshot().getId() : null)
        .toSnapshotId(e.getToSnapshot().getId())
        .changeType(e.getChangeType().name())
        .entityType(e.getEntityType().name())
        .entityKey(e.getEntityKey())
        .deviceName(names.of(e.getToSnapshot().getId(), e.getEntityKey()))
        .oldValue(e.getOldValue())
        .newValue(e.getNewValue())
        .severity(e.getSeverity().name())
        .detectedAt(e.getDetectedAt())
        .reviewed(e.isReviewed())
        .notes(e.getNotes())
        .build();
  }
}
