package com.tracepcap.monitor.controller;

import com.tracepcap.governance.PermissionService;
import com.tracepcap.governance.PermissionAction;
import com.tracepcap.monitor.dto.AddSnapshotRequest;
import com.tracepcap.monitor.dto.NetworkSnapshotDto;
import com.tracepcap.monitor.dto.PatchSnapshotRequest;
import com.tracepcap.monitor.service.SnapshotService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/monitor/networks/{networkId}/snapshots")
@RequiredArgsConstructor
@Tag(name = "Monitor Snapshots", description = "Capture snapshots attached to a monitored network")
public class NetworkSnapshotController {

  private final PermissionService permissionService;

  private final SnapshotService snapshotService;

  private final com.tracepcap.monitor.service.TopTalkerService topTalkerService;

  @GetMapping
  @Operation(summary = "List snapshots for a network")
  public List<NetworkSnapshotDto> listSnapshots(@PathVariable UUID networkId) {
    return snapshotService.listSnapshots(networkId);
  }

  @PostMapping
  @ResponseStatus(HttpStatus.CREATED)
  @Operation(summary = "Add a snapshot to a network")
  public NetworkSnapshotDto addSnapshot(
      @PathVariable UUID networkId, @Valid @RequestBody AddSnapshotRequest request) {
    permissionService.require(PermissionAction.NETWORK_CAPTURES);
    return snapshotService.addSnapshot(networkId, request.getFileId(), request.getSubnetOverrides());
  }

  @PatchMapping("/{snapshotId}")
  @Operation(
      summary = "Update a snapshot's metadata",
      description = "Send the editVersion you loaded: if someone else saved this snapshot since, 409 STALE_EDIT.")
  public NetworkSnapshotDto patchSnapshot(
      @PathVariable UUID networkId,
      @PathVariable UUID snapshotId,
      @Valid @RequestBody PatchSnapshotRequest request) {
    permissionService.require(PermissionAction.NETWORK_CAPTURES);
    return snapshotService.patchSnapshot(networkId, snapshotId, request);
  }

  /** A capture's start time, set by hand (#359). */
  public record StartTimeRequest(@jakarta.validation.constraints.NotNull java.time.Instant startTime) {}

  @PutMapping("/{snapshotId}/start-time")
  @Operation(
      summary = "Set a snapshot's start time by hand",
      description = "For a capture recorded on a wrong clock (#359). The network's captures are put"
          + " back in time order, and its changes worked out again if that moved any.")
  public NetworkSnapshotDto setStartTime(
      @PathVariable UUID networkId,
      @PathVariable UUID snapshotId,
      @Valid @RequestBody StartTimeRequest request) {
    permissionService.require(PermissionAction.NETWORK_CAPTURES);
    return snapshotService.setStartTime(networkId, snapshotId, request.startTime());
  }

  @DeleteMapping("/{snapshotId}/start-time")
  @Operation(summary = "Go back to a snapshot's own start time, from its first packet")
  public NetworkSnapshotDto clearStartTime(@PathVariable UUID networkId, @PathVariable UUID snapshotId) {
    permissionService.require(PermissionAction.NETWORK_CAPTURES);
    return snapshotService.setStartTime(networkId, snapshotId, null);
  }

  @DeleteMapping("/{snapshotId}")
  @ResponseStatus(HttpStatus.NO_CONTENT)
  @Operation(summary = "Remove a snapshot from a network")
  public void removeSnapshot(@PathVariable UUID networkId, @PathVariable UUID snapshotId) {
    permissionService.require(PermissionAction.NETWORK_CAPTURES);
    snapshotService.removeSnapshot(networkId, snapshotId);
  }

  @GetMapping("/{snapshotId}/top-talkers")
  @Operation(summary = "The hosts that moved the most in a snapshot, each against its usual (#429)")
  public List<com.tracepcap.monitor.dto.TopTalkerDto> listTopTalkers(
      @PathVariable UUID networkId,
      @PathVariable UUID snapshotId,
      @RequestParam(defaultValue = "TOTAL") com.tracepcap.monitor.service.TopTalkerService.By by,
      @RequestParam(defaultValue = "10") int limit,
      @RequestParam(defaultValue = "true") boolean localOnly) {
    return topTalkerService.topTalkers(networkId, snapshotId, by, limit, localOnly);
  }
}
