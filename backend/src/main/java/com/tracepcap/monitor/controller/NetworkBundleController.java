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
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody;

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
          + " suppressions, device links, timeline events and notes, as JSON. Captures aren't included: see"
          + " bundle-archive. Audited.")
  public ResponseEntity<ObjectNode> export(@PathVariable UUID networkId) {
    ObjectNode bundle = bundles.export(networkId);
    return ResponseEntity.ok()
        .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + fileName(bundle) + ".tracepcap-network.json\"")
        .body(bundle);
  }

  @GetMapping("/networks/{networkId}/bundle-archive")
  @Operation(
      summary = "Export a network with its captures",
      description = "A tar of the bundle (network.json, with each snapshot's reviews, notes, subnet overrides and role"
          + " labels) and the captures under captures/. Needs EXPORT_PACKETS as well. Audited.")
  public ResponseEntity<StreamingResponseBody> exportWithCaptures(@PathVariable UUID networkId) {
    ObjectNode bundle = bundles.prepareWithCaptures(networkId);
    StreamingResponseBody body = out -> bundles.writeTar(bundle, out);
    return ResponseEntity.ok()
        .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"" + fileName(bundle) + ".tracepcap-network.tar\"")
        .contentType(MediaType.parseMediaType("application/x-tar"))
        .body(body);
  }

  private static String fileName(ObjectNode bundle) {
    return bundle.path("network").path("name").asText("network").replaceAll("[^A-Za-z0-9._-]+", "-");
  }

  @PostMapping("/network-imports")
  @ResponseStatus(HttpStatus.CREATED)
  @Operation(
      summary = "Import a network bundle as a new network",
      description = "Always a new network with new ids; nothing existing is changed. A bundle with snapshots names each"
          + " one's capture here (fileId), uploaded and analysed first; that also needs NETWORK_CAPTURES. Needs NETWORK_CREATE. Audited.")
  public NetworkBundleImportDto importBundle(@RequestBody JsonNode bundle) {
    return bundles.importBundle(bundle);
  }
}
