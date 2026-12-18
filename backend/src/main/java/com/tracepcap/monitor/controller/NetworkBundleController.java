package com.tracepcap.monitor.controller;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.tracepcap.monitor.dto.NetworkBundleImportDto;
import com.tracepcap.monitor.service.NetworkBundleService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/monitor")
@RequiredArgsConstructor
@Tag(name = "Monitor Network Bundles", description = "Move one monitored network to another deployment")
public class NetworkBundleController {

  private final NetworkBundleService bundles;

  @GetMapping("/networks/{networkId}/bundle")
  @Operation(
      summary = "Export a network as a portable bundle",
      description = "Its definition, settings, baseline, subnet labels, ranges, org rules, network detection rules,"
          + " suppressions, device links, timeline events and notes, as JSON. Captures aren't included. Audited.")
  public ResponseEntity<ObjectNode> export(@PathVariable UUID networkId) {
    ObjectNode bundle = bundles.export(networkId);
    String name = bundle.path("network").path("name").asText("network").replaceAll("[^A-Za-z0-9._-]+", "-");
    return ResponseEntity.ok()
        .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + name + ".tracepcap-network.json\"")
        .body(bundle);
  }

  @PostMapping("/network-imports")
  @ResponseStatus(HttpStatus.CREATED)
  @Operation(
      summary = "Import a network bundle as a new network",
      description = "Always a new network with new ids; nothing existing is changed. Needs NETWORK_CREATE. Audited.")
  public NetworkBundleImportDto importBundle(@RequestBody JsonNode bundle) {
    return bundles.importBundle(bundle);
  }
}
