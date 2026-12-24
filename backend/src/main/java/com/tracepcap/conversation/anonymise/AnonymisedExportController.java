package com.tracepcap.conversation.anonymise;

import com.tracepcap.governance.AuditContext;
import com.tracepcap.governance.AuditedAccess;
import com.tracepcap.governance.PermissionAction;
import com.tracepcap.governance.PermissionService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.OutputStream;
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
import org.springframework.web.bind.annotation.RestController;

/** Anonymised exports of a capture (#1485): created, rewritten in the background, then downloaded. */
@RestController
@RequiredArgsConstructor
@Tag(name = "Anonymised exports", description = "A capture with addresses and MACs replaced and payloads cut, to share")
public class AnonymisedExportController {

  private final AnonymisedExportService service;
  private final PermissionService permissionService;

  @PostMapping("/files/{fileId}/anonymised-exports")
  @Operation(summary = "Start an anonymised export of a capture; the answer carries its key, once")
  public ResponseEntity<AnonymisedExportDto> createAnonymisedExport(
      @PathVariable UUID fileId, @RequestBody CreateAnonymisedExportRequest request) {
    permissionService.require(PermissionAction.EXPORT_PACKETS);
    AnonymisedExportDto made = service.create(fileId, request);
    AuditContext.describe(made.id().toString(), "anonymised export");
    return ResponseEntity.status(HttpStatus.CREATED).body(made);
  }

  @GetMapping("/files/{fileId}/anonymised-exports")
  @Operation(summary = "A capture's anonymised exports, newest first")
  public List<AnonymisedExportDto> listAnonymisedExports(@PathVariable UUID fileId) {
    permissionService.require(PermissionAction.SEE_CAPTURES);
    return service.list(fileId);
  }

  @GetMapping("/anonymised-exports/{id}")
  @Operation(summary = "One anonymised export: whether it's done, and what it replaced")
  public AnonymisedExportDto getAnonymisedExport(@PathVariable UUID id) {
    permissionService.require(PermissionAction.SEE_CAPTURES);
    return service.get(id);
  }

  @AuditedAccess
  @GetMapping("/anonymised-exports/{id}/download")
  @Operation(summary = "Download an anonymised export's pcap")
  public void downloadAnonymisedExport(@PathVariable UUID id, HttpServletResponse response) throws IOException {
    permissionService.require(PermissionAction.EXPORT_PACKETS);
    String name = service.downloadName(id);
    AuditContext.describe(id.toString(), name);
    response.setContentType("application/vnd.tcpdump.pcap");
    response.setHeader("Content-Disposition", "attachment; filename=\"" + name + "\"");
    try (OutputStream out = response.getOutputStream()) {
      service.download(id, out);
    }
  }

  @AuditedAccess
  @GetMapping("/anonymised-exports/{id}/mapping")
  @Operation(summary = "What each address, MAC and name became (CSV): it re-identifies the export, so keep it")
  public void downloadAnonymisedExportMapping(@PathVariable UUID id, HttpServletResponse response) throws IOException {
    permissionService.require(PermissionAction.EXPORT_PACKETS);
    String name = service.downloadName(id).replace(".pcap", "-mapping.csv");
    AuditContext.describe(id.toString(), name);
    response.setContentType("text/csv");
    response.setHeader("Content-Disposition", "attachment; filename=\"" + name + "\"");
    try (OutputStream out = response.getOutputStream()) {
      service.mapping(id, out);
    }
  }

  @AuditedAccess
  @GetMapping("/anonymised-exports/{id}/conversations")
  @Operation(summary = "The export's conversations as CSV, under its own mapping, so they agree with its pcap")
  public void downloadAnonymisedExportConversations(@PathVariable UUID id, HttpServletResponse response)
      throws IOException {
    permissionService.require(PermissionAction.EXPORT_PACKETS);
    String name = service.downloadName(id).replace(".pcap", "-conversations.csv");
    AuditContext.describe(id.toString(), name);
    response.setContentType("text/csv");
    response.setHeader("Content-Disposition", "attachment; filename=\"" + name + "\"");
    try (OutputStream out = response.getOutputStream()) {
      service.conversationsCsv(id, out);
    }
  }

  @DeleteMapping("/anonymised-exports/{id}")
  @Operation(summary = "Delete an anonymised export, its file and its mapping")
  public ResponseEntity<Void> deleteAnonymisedExport(@PathVariable UUID id) {
    permissionService.require(PermissionAction.EXPORT_PACKETS);
    service.delete(id);
    return ResponseEntity.noContent().build();
  }
}
