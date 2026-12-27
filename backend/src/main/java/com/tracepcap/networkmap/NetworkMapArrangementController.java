package com.tracepcap.networkmap;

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
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** Named arrangements of a capture's network map (#1685). */
@RestController
@RequestMapping("/files")
@RequiredArgsConstructor
@Tag(name = "Network Map", description = "The analyst's edits to a capture's network map")
public class NetworkMapArrangementController {

  private final NetworkMapArrangementService service;

  @GetMapping("/{fileId}/network-map-arrangements")
  @Operation(
      summary = "A capture's named map arrangements",
      description = "Each saved arrangement's name, when and by whom it was saved, and how many groups, placements and notes it holds. Sorted by name.")
  public List<NetworkMapArrangement.Dto> list(@PathVariable UUID fileId) {
    return service.list(fileId);
  }

  @GetMapping("/{fileId}/network-map-arrangements/{id}")
  @Operation(
      summary = "One named arrangement, with its edits",
      description = "To apply it, save its edits as the capture's network map (PUT network-map-edits).")
  public NetworkMapArrangement.Dto get(@PathVariable UUID fileId, @PathVariable UUID id) {
    return service.get(fileId, id);
  }

  @PostMapping("/{fileId}/network-map-arrangements")
  @Operation(
      summary = "Save the map under a name",
      description = "Saves the given edits (the map as shown) under a name: 201 for a new name; a name already used for this capture is replaced (200). Needs the NETWORK_MAP permission. Audited.")
  public ResponseEntity<NetworkMapArrangement.Dto> save(
      @PathVariable UUID fileId, @Valid @RequestBody NetworkMapArrangement.SaveRequest request) {
    var saved = service.save(fileId, request);
    return ResponseEntity.status(saved.created() ? HttpStatus.CREATED : HttpStatus.OK).body(saved.arrangement());
  }

  @DeleteMapping("/{fileId}/network-map-arrangements/{id}")
  @Operation(summary = "Delete a named arrangement", description = "Needs the NETWORK_MAP permission. Audited.")
  public ResponseEntity<Void> delete(@PathVariable UUID fileId, @PathVariable UUID id) {
    service.delete(fileId, id);
    return ResponseEntity.noContent().build();
  }
}
