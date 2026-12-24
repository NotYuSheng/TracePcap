package com.tracepcap.hunt;

import com.tracepcap.governance.PermissionAction;
import com.tracepcap.governance.PermissionService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.Valid;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

/** Hunts (#1491): group, count and sort a capture's facts, from a guided builder; and saved hunts. */
@RestController
@RequiredArgsConstructor
@Tag(name = "Hunts", description = "Aggregate a capture's facts: filter, group, count, sort; save a hunt to rerun")
public class HuntController {

  private final HuntService service;
  private final PermissionService permissionService;

  @GetMapping("/hunt-sources")
  @Operation(summary = "What a hunt can start from: each source's fields and measures")
  public List<HuntSourceDto> listHuntSources() {
    permissionService.require(PermissionAction.SEE_CAPTURES);
    return service.sources();
  }

  @PostMapping("/files/{fileId}/hunt-results")
  @Operation(summary = "Run a hunt against a capture; answers at once, never stored")
  public HuntResultDto runHunt(@PathVariable UUID fileId, @RequestBody HuntDefinition hunt) {
    permissionService.require(PermissionAction.SEE_CAPTURES);
    return service.run(fileId, hunt);
  }

  @GetMapping("/hunts")
  @Operation(summary = "Saved hunts, by name")
  public List<SavedHuntDto> listSavedHunts() {
    permissionService.require(PermissionAction.SEE_CAPTURES);
    return service.list();
  }

  @PostMapping("/hunts")
  @Operation(summary = "Save a hunt to run against any capture")
  public ResponseEntity<SavedHuntDto> createSavedHunt(@Valid @RequestBody SavedHuntDto.Request request) {
    permissionService.require(PermissionAction.SEE_CAPTURES);
    return ResponseEntity.status(HttpStatus.CREATED).body(service.create(request));
  }

  @PutMapping("/hunts/{id}")
  @Operation(summary = "Rename or change a saved hunt (who saved it, or an admin)")
  public SavedHuntDto updateSavedHunt(@PathVariable UUID id, @Valid @RequestBody SavedHuntDto.Request request) {
    permissionService.require(PermissionAction.SEE_CAPTURES);
    return service.update(id, request);
  }

  @DeleteMapping("/hunts/{id}")
  @Operation(summary = "Delete a saved hunt (who saved it, or an admin)")
  public ResponseEntity<Void> deleteSavedHunt(@PathVariable UUID id) {
    permissionService.require(PermissionAction.SEE_CAPTURES);
    service.delete(id);
    return ResponseEntity.noContent().build();
  }
}
