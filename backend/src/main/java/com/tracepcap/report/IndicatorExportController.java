package com.tracepcap.report;

import com.tracepcap.common.exception.ResourceNotFoundException;
import com.tracepcap.file.repository.FileRepository;
import com.tracepcap.governance.PermissionAction;
import com.tracepcap.governance.PermissionService;
import com.tracepcap.knowledge.service.IndicatorFormats;
import com.tracepcap.knowledge.service.IndicatorService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** A capture's indicators of compromise, to read or download (#1489). */
@RestController
@RequestMapping("/files/{fileId}/indicators")
@RequiredArgsConstructor
@Tag(name = "Indicators", description = "A capture's indicators of compromise, as JSON, CSV or a STIX 2.1 bundle")
public class IndicatorExportController {

  private final PermissionService permissionService;
  private final IndicatorService indicators;
  private final FileRepository files;

  @GetMapping
  @Operation(
      summary = "The capture's indicators of compromise",
      description = "Only from answered checks (C2 servers and the URLs, server names and TLS/SSH"
          + " fingerprints of the traffic with them, remote-access servers, downloaded files), each with"
          + " its confidence (0 to 100), sources and when it was seen (#1489).")
  public List<IndicatorService.Indicator> list(@PathVariable UUID fileId) {
    return indicators.forFile(requireFile(fileId));
  }

  @GetMapping("/json")
  @Operation(summary = "Download the capture's indicators as a JSON file")
  public ResponseEntity<List<IndicatorService.Indicator>> json(@PathVariable UUID fileId) {
    permissionService.require(PermissionAction.DOWNLOAD_REPORT);
    return ResponseEntity.ok()
        .header(HttpHeaders.CONTENT_DISPOSITION, attachment("tracepcap-indicators-" + fileId + ".json"))
        .contentType(MediaType.APPLICATION_JSON)
        .body(indicators.forFile(requireFile(fileId)));
  }

  @GetMapping(value = "/csv", produces = "text/csv")
  @Operation(summary = "Download the capture's indicators as CSV, for a block list")
  public ResponseEntity<String> csv(@PathVariable UUID fileId) {
    permissionService.require(PermissionAction.DOWNLOAD_REPORT);
    String body = IndicatorFormats.csv(indicators.forFile(requireFile(fileId)));
    return ResponseEntity.ok()
        .header(HttpHeaders.CONTENT_DISPOSITION, attachment("tracepcap-indicators-" + fileId + ".csv"))
        .contentType(new MediaType("text", "csv", java.nio.charset.StandardCharsets.UTF_8))
        .body(body);
  }

  @GetMapping("/stix-bundle")
  @Operation(
      summary = "Download the capture's indicators as a STIX 2.1 bundle",
      description = "An indicator and a sighting per indicator, the malware families and ATT&CK techniques"
          + " as malware and attack-patterns, and 'indicates' relationships, for MISP or OpenCTI. Ids are"
          + " derived from the content, so a re-export updates rather than duplicates.")
  public ResponseEntity<Map<String, Object>> stix(@PathVariable UUID fileId) {
    permissionService.require(PermissionAction.DOWNLOAD_REPORT);
    var file = files.findById(fileId).orElseThrow(() -> new ResourceNotFoundException("File not found: " + fileId));
    var bundle = IndicatorFormats.stixBundle(fileId, file.getFileName(), indicators.forFile(fileId), Instant.now());
    return ResponseEntity.ok()
        .header(HttpHeaders.CONTENT_DISPOSITION, attachment("tracepcap-stix-" + fileId + ".json"))
        .contentType(MediaType.APPLICATION_JSON)
        .body(bundle);
  }

  @GetMapping(value = "/zeek-intel", produces = "text/plain")
  @Operation(
      summary = "Download the capture's indicators as a Zeek Intel file",
      description = "For a Zeek sensor's Intel framework: the malicious addresses, domains, URLs and file"
          + " hashes (confidence 50 or more), tab-separated with the base meta fields. Load it with"
          + " Intel::read_files; file hashes match only if the sensor computes SHA-256.")
  public ResponseEntity<String> zeekIntel(@PathVariable UUID fileId) {
    permissionService.require(PermissionAction.DOWNLOAD_REPORT);
    var file = files.findById(fileId).orElseThrow(() -> new ResourceNotFoundException("File not found: " + fileId));
    return text("tracepcap-zeek-intel-" + fileId + ".dat",
        IndicatorFormats.zeekIntel(fileId, file.getFileName(), indicators.forFile(fileId)));
  }

  @GetMapping(value = "/blocklist/{kind}", produces = "text/plain")
  @Operation(
      summary = "Download a plain block list of the capture's malicious addresses or domains",
      description = "One value per line, confidence 50 or more: 'addresses' for a firewall, 'domains' for a"
          + " DNS filter. Server names seen on a C2's address stay out, since a CDN hosts other sites.")
  public ResponseEntity<String> blockList(@PathVariable UUID fileId, @PathVariable String kind) {
    permissionService.require(PermissionAction.DOWNLOAD_REPORT);
    IndicatorFormats.BlockListKind k = switch (kind) {
      case "addresses" -> IndicatorFormats.BlockListKind.ADDRESSES;
      case "domains" -> IndicatorFormats.BlockListKind.DOMAINS;
      default -> throw new ResourceNotFoundException("No block list of " + kind + ": use addresses or domains");
    };
    return text("tracepcap-blocklist-" + kind + "-" + fileId + ".txt",
        IndicatorFormats.blockList(indicators.forFile(requireFile(fileId)), k));
  }

  private static ResponseEntity<String> text(String name, String body) {
    return ResponseEntity.ok()
        .header(HttpHeaders.CONTENT_DISPOSITION, attachment(name))
        .contentType(new MediaType("text", "plain", java.nio.charset.StandardCharsets.UTF_8))
        .body(body);
  }

  private UUID requireFile(UUID fileId) {
    if (!files.existsById(fileId)) throw new ResourceNotFoundException("File not found: " + fileId);
    return fileId;
  }

  private static String attachment(String name) {
    return ContentDisposition.builder("attachment").filename(name).build().toString();
  }
}
