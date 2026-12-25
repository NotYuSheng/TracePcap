package com.tracepcap.insights.controller;

import com.tracepcap.common.aijob.AiJobDto;
import com.tracepcap.common.aijob.AiJobService;
import com.tracepcap.governance.PermissionAction;
import com.tracepcap.governance.PermissionService;
import com.tracepcap.insights.dto.NetworkStoryDto;
import com.tracepcap.insights.dto.NetworkStoryRequest;
import com.tracepcap.insights.service.NetworkStoryService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

/** A monitored network's story over a range of its captures: the Monitor Story tab. */
@RestController
@RequiredArgsConstructor
@Tag(name = "Network Story", description = "The AI story of how a monitored network changed over a range of captures")
public class NetworkStoryController {

  public static final String KIND = "NETWORK_STORY";

  private final PermissionService permissionService;
  private final AiJobService jobs;
  private final NetworkStoryService stories;

  @PostMapping("/monitor/networks/{networkId}/story-jobs")
  @ResponseStatus(HttpStatus.CREATED)
  @Operation(
      summary = "Write the network's story over a range of captures, in the background",
      description = "Queues the story and returns at once with the job WAITING; check on it at /ai-jobs/{id}. The range is fromSnapshotId to toSnapshotId, both included; leaving either out means the network's first or last capture, so an empty body covers the whole timeline. A bad range fails at once with 400. The job's subjectKey is the range, \"first:last\" capture ids; asking again for the same range while its job waits or runs returns that job, and other ranges queue their own.")
  public AiJobDto start(@PathVariable UUID networkId, @RequestBody(required = false) NetworkStoryRequest request) {
    permissionService.require(PermissionAction.ASK_AI);
    String range = stories.checkRange(networkId, request);
    String name = stories.networkName(networkId);
    // One job per range ("first:last" capture ids): another range can queue while one is written.
    return jobs.submitFor(KIND, networkId, range, name, () -> stories.generate(networkId, request));
  }

  @GetMapping("/monitor/networks/{networkId}/stories/latest")
  @Operation(
      summary = "The latest story over a range",
      description = "With fromSnapshotId and toSnapshotId, the latest story over exactly that range; with neither, the network's latest story, whatever its range. 204 when there's none.")
  public ResponseEntity<NetworkStoryDto> latest(
      @PathVariable UUID networkId,
      @RequestParam(required = false) UUID fromSnapshotId,
      @RequestParam(required = false) UUID toSnapshotId) {
    return stories.latest(networkId, fromSnapshotId, toSnapshotId)
        .map(ResponseEntity::ok)
        .orElseGet(() -> ResponseEntity.noContent().build());
  }
}
