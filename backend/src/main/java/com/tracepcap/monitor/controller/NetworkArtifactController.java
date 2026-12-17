package com.tracepcap.monitor.controller;

import com.tracepcap.common.dto.PagedResponse;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.NetworkCertificate;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.NetworkCredential;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.NetworkDnsName;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.RevealLoginRequest;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.RevealedLogin;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.NetworkFile;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.NetworkWebRequest;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.NetworkUserAgent;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.NetworkWebsite;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.NetworkArtifactSummary;
import com.tracepcap.monitor.service.NetworkArtifactService;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.validation.annotation.Validated;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/** What a monitored network's captures revealed, across its snapshots (#1536). */
@RestController
@RequestMapping("/monitor/networks/{networkId}/artifacts")
@RequiredArgsConstructor
@Validated
@Tag(name = "Network Artifacts", description = "A monitored network's artifacts across its snapshots")
public class NetworkArtifactController {

  private static final int MAX_PAGE_SIZE = 200;

  private final NetworkArtifactService service;

  @GetMapping
  @Operation(summary = "How many of each artifact the network's snapshots revealed, and how many are new in the latest")
  public NetworkArtifactSummary networkArtifactSummary(@PathVariable UUID networkId) {
    return service.summary(networkId);
  }

  @GetMapping("/websites")
  @Operation(
      summary = "The websites the network's clients reached, across its snapshots, newest first",
      description = "Each row says which snapshot it first and last appeared in, and in how many. newOnly keeps those first seen in the latest snapshot.")
  public PagedResponse<NetworkWebsite> networkWebsites(
      @PathVariable UUID networkId,
      @RequestParam(required = false) String q,
      @RequestParam(defaultValue = "false") boolean newOnly,
      @RequestParam(defaultValue = "1") @Min(1) int page,
      @RequestParam(defaultValue = "50") @Min(1) @Max(MAX_PAGE_SIZE) int pageSize) {
    return service.websites(networkId, q, newOnly, page, pageSize);
  }

  @GetMapping("/certificates")
  @Operation(summary = "The server certificates seen across the network's snapshots, newest first")
  public PagedResponse<NetworkCertificate> networkCertificates(
      @PathVariable UUID networkId,
      @RequestParam(required = false) String q,
      @RequestParam(defaultValue = "false") boolean newOnly,
      @RequestParam(defaultValue = "1") @Min(1) int page,
      @RequestParam(defaultValue = "50") @Min(1) @Max(MAX_PAGE_SIZE) int pageSize) {
    return service.certificates(networkId, q, newOnly, page, pageSize);
  }

  @GetMapping("/user-agents")
  @Operation(summary = "The HTTP user agents seen across the network's snapshots, newest first")
  public PagedResponse<NetworkUserAgent> networkUserAgents(
      @PathVariable UUID networkId,
      @RequestParam(required = false) String q,
      @RequestParam(defaultValue = "false") boolean newOnly,
      @RequestParam(defaultValue = "1") @Min(1) int page,
      @RequestParam(defaultValue = "50") @Min(1) @Max(MAX_PAGE_SIZE) int pageSize) {
    return service.userAgents(networkId, q, newOnly, page, pageSize);
  }

  @GetMapping("/dns-names")
  @Operation(
      summary = "Every name looked up across the network's snapshots, newest first",
      description = "With newOnly, the names first looked up in the latest snapshot: a new unanswered name is often malware trying generated domains.")
  public PagedResponse<NetworkDnsName> networkDnsNames(
      @PathVariable UUID networkId,
      @RequestParam(required = false) String q,
      @RequestParam(defaultValue = "false") boolean newOnly,
      @RequestParam(defaultValue = "1") @Min(1) int page,
      @RequestParam(defaultValue = "50") @Min(1) @Max(MAX_PAGE_SIZE) int pageSize) {
    return service.dnsNames(networkId, q, newOnly, page, pageSize);
  }

  @GetMapping("/web-requests")
  @Operation(summary = "Every path the network's web servers served, across its snapshots, newest first")
  public PagedResponse<NetworkWebRequest> networkWebRequests(
      @PathVariable UUID networkId,
      @RequestParam(required = false) String q,
      @RequestParam(defaultValue = "false") boolean newOnly,
      @RequestParam(defaultValue = "1") @Min(1) int page,
      @RequestParam(defaultValue = "50") @Min(1) @Max(MAX_PAGE_SIZE) int pageSize) {
    return service.webRequests(networkId, q, newOnly, page, pageSize);
  }

  @GetMapping("/files")
  @Operation(
      summary = "The files the network's captures carried, one row per contents (SHA-256), malicious first",
      description = "A file downloaded again is one row seen in several snapshots; newOnly keeps hashes first seen in the latest.")
  public PagedResponse<NetworkFile> networkFiles(
      @PathVariable UUID networkId,
      @RequestParam(required = false) String q,
      @RequestParam(defaultValue = "false") boolean newOnly,
      @RequestParam(defaultValue = "1") @Min(1) int page,
      @RequestParam(defaultValue = "50") @Min(1) @Max(MAX_PAGE_SIZE) int pageSize) {
    return service.files(networkId, q, newOnly, page, pageSize);
  }

  @GetMapping("/credentials")
  @Operation(
      summary = "The logins the network's captures sent in the clear, and password hashes, across its snapshots",
      description = "One row per protocol, server, user and kind, never a secret: distinctSecrets says how many different ones were sent. Working logins first.")
  public PagedResponse<NetworkCredential> networkCredentials(
      @PathVariable UUID networkId,
      @RequestParam(required = false) String q,
      @RequestParam(defaultValue = "false") boolean newOnly,
      @RequestParam(defaultValue = "1") @Min(1) int page,
      @RequestParam(defaultValue = "50") @Min(1) @Max(MAX_PAGE_SIZE) int pageSize) {
    return service.credentials(networkId, q, newOnly, page, pageSize);
  }

  @PostMapping("/credentials/reveal")
  @Operation(
      summary = "Reveal every secret one login sent across the network's snapshots",
      description = "Needs the REVEAL_CREDENTIALS permission. Each credential read is audited, as revealing it in its capture is.")
  public RevealedLogin revealNetworkCredential(
      @PathVariable UUID networkId, @Valid @RequestBody RevealLoginRequest request) {
    return service.reveal(networkId, request);
  }
}
