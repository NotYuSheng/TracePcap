package com.tracepcap.report;

import com.tracepcap.governance.PermissionService;
import com.tracepcap.governance.PermissionAction;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.method.annotation.StreamingResponseBody;

@Slf4j
@RestController
@RequestMapping("/files")
@RequiredArgsConstructor
@Tag(name = "Reports", description = "Generate single-file and comparison PDF reports")
public class ReportController {

  private final PermissionService permissionService;
  private final com.tracepcap.governance.AuditLogService auditLog;

  private final ReportService reportService;
  private final CompareReportService compareReportService;

  @PostMapping("/{fileId}/report")
  @Operation(summary = "Generate and download a PDF analysis report for a PCAP file")
  public ResponseEntity<StreamingResponseBody> downloadReport(
      @PathVariable UUID fileId, @RequestBody(required = false) ReportRequest request) {
    permissionService.require(PermissionAction.DOWNLOAD_REPORT);

    log.info("POST /api/files/{}/report", fileId);

    ReportRequest req = request != null ? request : new ReportRequest();
    // Pages and emails as shown are gated like viewing them in the app (#1490), and audited.
    if (req.effectiveSections().contains(ReportRequest.Section.RENDERED)) {
      permissionService.require(PermissionAction.VIEW_RENDERED_SESSIONS);
      // Its own transaction: this request has none, and the entry must stand whatever the PDF does.
      auditLog.recordRequest("file.report.rendered", "file", fileId.toString(),
          java.util.Map.of("summary", "Report with pages and emails as shown"));
    }
    StreamingResponseBody body = out -> reportService.generateReport(fileId, req, out);

    return ResponseEntity.ok()
        .header(
            HttpHeaders.CONTENT_DISPOSITION,
            ContentDisposition.builder("attachment")
                .filename("tracepcap-report-" + fileId + ".pdf")
                .build()
                .toString())
        .contentType(MediaType.APPLICATION_PDF)
        .body(body);
  }

  @GetMapping("/{fileId}/attack-navigator-layer")
  @Operation(
      summary = "Download the capture's ATT&CK techniques as an ATT&CK Navigator layer",
      description = "A Navigator layer file (format 4.5, Enterprise) of the techniques TracePcap tagged on"
          + " this capture (#1480). Each technique's score is the evidence behind it and its comment"
          + " says where each tag came from; tactic-only tags are listed in the description.")
  public ResponseEntity<com.tracepcap.knowledge.service.NavigatorLayer.Layer> downloadNavigatorLayer(
      @PathVariable UUID fileId) {
    permissionService.require(PermissionAction.DOWNLOAD_REPORT);
    return ResponseEntity.ok()
        .header(HttpHeaders.CONTENT_DISPOSITION, ContentDisposition.builder("attachment")
            .filename("tracepcap-attack-layer-" + fileId + ".json").build().toString())
        .contentType(MediaType.APPLICATION_JSON)
        .body(reportService.navigatorLayer(fileId));
  }

  @PostMapping("/compare/report")
  @Operation(summary = "Generate and download a PDF compare-topology report for multiple PCAP files")
  public ResponseEntity<StreamingResponseBody> downloadCompareReport(
      @RequestBody CompareReportRequest request) {
    permissionService.require(PermissionAction.DOWNLOAD_REPORT);

    log.info("POST /api/files/compare/report — {} files", request.getFileIds() != null ? request.getFileIds().size() : 0);

    StreamingResponseBody body = out -> compareReportService.generateReport(request, out);

    // Build filename: tracepcap-compare-report-<id1>-<id2>-....pdf
    // Cap at a safe length to avoid filesystem limits (ext4/NTFS: 255 chars).
    String ids;
    if (request.getFileIds() == null || request.getFileIds().isEmpty()) {
      ids = "unknown";
    } else {
      String joined = request.getFileIds().stream()
          .map(UUID::toString)
          .collect(java.util.stream.Collectors.joining("-"));
      ids = joined.length() > 180 ? request.getFileIds().get(0) + "-and-" + (request.getFileIds().size() - 1) + "-more" : joined;
    }
    String filename = "tracepcap-compare-report-" + ids + ".pdf";

    return ResponseEntity.ok()
        .header(
            HttpHeaders.CONTENT_DISPOSITION,
            ContentDisposition.builder("attachment")
                .filename(filename)
                .build()
                .toString())
        .contentType(MediaType.APPLICATION_PDF)
        .body(body);
  }
}
