package com.tracepcap.artifacts.controller;

import com.tracepcap.analysis.spi.ConversationArtifactLookup;
import com.tracepcap.analysis.spi.ConversationArtifactLookup.Certificate;
import com.tracepcap.analysis.spi.ConversationArtifactLookup.UserAgent;
import com.tracepcap.analysis.spi.ConversationArtifactLookup.Website;
import com.tracepcap.analysis.spi.CredentialLookup;
import com.tracepcap.artifacts.dto.ArtifactSummary;
import com.tracepcap.artifacts.dto.RevealedSecret;
import com.tracepcap.artifacts.service.CredentialRevealService;
import com.tracepcap.common.dto.PagedResponse;
import com.tracepcap.common.exception.ResourceNotFoundException;
import com.tracepcap.extraction.repository.ExtractedFileRepository;
import com.tracepcap.file.repository.FileRepository;
import com.tracepcap.hostlog.service.HostLogArtifacts;
import com.tracepcap.hostlog.service.HostLogArtifacts.DnsName;
import com.tracepcap.hostlog.service.HostLogArtifacts.WebRequest;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Everything a capture revealed, one section at a time (#1528): the websites its clients reached,
 * the names they looked up, the web paths served, the certificates and the user agents. Each
 * section is a page, searchable, the most-seen first.
 */
@RestController
@Validated
@RequestMapping("/files/{fileId}/artifacts")
@RequiredArgsConstructor
@Tag(name = "Artifacts", description = "Everything a capture revealed, in one place, section by section")
public class ArtifactsController {

  private static final int MAX_PAGE_SIZE = 200;

  private final FileRepository fileRepository;
  private final ExtractedFileRepository extractedFileRepository;
  private final ConversationArtifactLookup conversations;
  private final HostLogArtifacts hostLogs;
  private final CredentialLookup credentials;
  private final CredentialRevealService credentialReveal;

  @GetMapping
  @Operation(summary = "How many of each artifact a capture revealed")
  public ArtifactSummary summary(@PathVariable UUID fileId) {
    requireFile(fileId);
    ConversationArtifactLookup.Counts c = conversations.counts(fileId);
    HostLogArtifacts.Counts h = hostLogs.counts(fileId);
    return new ArtifactSummary(extractedFileRepository.countByFileId(fileId), c.websites(), h.dnsNames(),
        h.webRequests(), c.certificates(), c.userAgents(), credentials.count(fileId));
  }

  @GetMapping("/websites")
  @Operation(summary = "The websites (server names) the capture's clients reached, most-visited first")
  public PagedResponse<Website> websites(
      @PathVariable UUID fileId, @RequestParam(required = false) String q,
      @RequestParam(defaultValue = "1") @Min(1) int page,
      @RequestParam(defaultValue = "50") @Min(1) @Max(MAX_PAGE_SIZE) int pageSize) {
    requireFile(fileId);
    return conversations.websites(fileId, q, page, pageSize);
  }

  @GetMapping("/dns-names")
  @Operation(summary = "Every name looked up in the capture, across every DNS server, most-asked first")
  public PagedResponse<DnsName> dnsNames(
      @PathVariable UUID fileId, @RequestParam(required = false) String q,
      @RequestParam(defaultValue = "1") @Min(1) int page,
      @RequestParam(defaultValue = "50") @Min(1) @Max(MAX_PAGE_SIZE) int pageSize) {
    requireFile(fileId);
    return hostLogs.dnsNames(fileId, q, page, pageSize);
  }

  @GetMapping("/web-requests")
  @Operation(summary = "Every web path a server in the capture served, most-requested first")
  public PagedResponse<WebRequest> webRequests(
      @PathVariable UUID fileId, @RequestParam(required = false) String q,
      @RequestParam(defaultValue = "1") @Min(1) int page,
      @RequestParam(defaultValue = "50") @Min(1) @Max(MAX_PAGE_SIZE) int pageSize) {
    requireFile(fileId);
    return hostLogs.webRequests(fileId, q, page, pageSize);
  }

  @GetMapping("/certificates")
  @Operation(summary = "Every server certificate seen in the capture, and the servers that sent it")
  public PagedResponse<Certificate> certificates(
      @PathVariable UUID fileId, @RequestParam(required = false) String q,
      @RequestParam(defaultValue = "1") @Min(1) int page,
      @RequestParam(defaultValue = "50") @Min(1) @Max(MAX_PAGE_SIZE) int pageSize) {
    requireFile(fileId);
    return conversations.certificates(fileId, q, page, pageSize);
  }

  @GetMapping("/user-agents")
  @Operation(summary = "Every HTTP user agent seen in the capture, and the clients that sent it")
  public PagedResponse<UserAgent> userAgents(
      @PathVariable UUID fileId, @RequestParam(required = false) String q,
      @RequestParam(defaultValue = "1") @Min(1) int page,
      @RequestParam(defaultValue = "50") @Min(1) @Max(MAX_PAGE_SIZE) int pageSize) {
    requireFile(fileId);
    return conversations.userAgents(fileId, q, page, pageSize);
  }

  @GetMapping("/credentials")
  @Operation(summary = "Every credential the capture sent in the clear, those that worked first; secrets masked")
  public PagedResponse<CredentialLookup.Credential> credentials(
      @PathVariable UUID fileId, @RequestParam(required = false) String q,
      @RequestParam(defaultValue = "1") @Min(1) int page,
      @RequestParam(defaultValue = "50") @Min(1) @Max(MAX_PAGE_SIZE) int pageSize) {
    requireFile(fileId);
    return credentials.credentials(fileId, q, page, pageSize);
  }

  @PostMapping("/credentials/{credentialId}/reveal")
  @Operation(summary = "Reveal one captured password; needs Reveal captured passwords, and is audited")
  public RevealedSecret revealCredential(@PathVariable UUID fileId, @PathVariable long credentialId) {
    requireFile(fileId);
    return new RevealedSecret(credentialReveal.reveal(fileId, credentialId));
  }

  private void requireFile(UUID fileId) {
    if (!fileRepository.existsById(fileId)) throw new ResourceNotFoundException("File not found: " + fileId);
  }
}
