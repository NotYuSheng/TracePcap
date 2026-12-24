package com.tracepcap.monitor.dto;

import com.tracepcap.analysis.spi.ConversationArtifactLookup.Certificate;
import com.tracepcap.analysis.spi.CredentialLookup.CredentialGroup;
import com.tracepcap.analysis.spi.ConversationArtifactLookup.UserAgent;
import com.tracepcap.analysis.spi.ConversationArtifactLookup.Website;
import com.tracepcap.extraction.service.ExtractedFileArtifacts.FileSummary;
import com.tracepcap.hostlog.service.HostLogArtifacts.DnsName;
import com.tracepcap.hostlog.service.HostLogArtifacts.WebRequest;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** A monitored network's artifacts across its snapshots (#1536). */
public final class NetworkArtifactDtos {

  private NetworkArtifactDtos() {}

  /** One snapshot, as the Monitor timeline names it. */
  public record ArtifactSnapshot(UUID snapshotId, int order, UUID fileId, String fileName, Instant capturedAt) {}

  /**
   * Where an artifact was seen: the first and last snapshot it appeared in, in how many of the
   * network's snapshots, and whether it first appeared in the latest one.
   */
  public record ArtifactSeen(ArtifactSnapshot first, ArtifactSnapshot last, int seenIn, int snapshotCount, boolean newInLatest) {}

  public record NetworkWebsite(Website website, ArtifactSeen seen) {}

  public record NetworkCertificate(Certificate certificate, ArtifactSeen seen) {}

  public record NetworkUserAgent(UserAgent userAgent, ArtifactSeen seen) {}

  public record NetworkDnsName(DnsName dnsName, ArtifactSeen seen) {}

  public record NetworkWebRequest(WebRequest webRequest, ArtifactSeen seen) {}

  public record NetworkFile(FileSummary file, ArtifactSeen seen) {}

  public record NetworkCredential(CredentialGroup credential, ArtifactSeen seen) {}

  /** Which login to reveal: the key a network's Credentials row merges on. */
  public record RevealLoginRequest(
      @NotBlank String protocol,
      @NotBlank String serverIp,
      @Min(0) @Max(65535) int serverPort,
      @NotBlank String username,
      @NotBlank String secretKind) {}

  /**
   * One secret a login sent in one capture, with how it fared there. A capture that sent the same
   * secret several times (from several clients) lists it once, its counts added.
   */
  public record RevealedSecretInCapture(ArtifactSnapshot snapshot, String secret, String outcome, int sent) {}

  /** Every secret a login sent across the network's captures, oldest capture first. */
  public record RevealedLogin(List<RevealedSecretInCapture> secrets) {}

  /** The sections' counts, and how many of each first appeared in the latest snapshot. */
  public record NetworkArtifactSummary(
      int snapshots,
      ArtifactSnapshot latest,
      long websites,
      long newWebsites,
      long certificates,
      long newCertificates,
      long userAgents,
      long newUserAgents,
      long dnsNames,
      long newDnsNames,
      long webRequests,
      long newWebRequests,
      long files,
      long newFiles,
      long maliciousFiles,
      long credentials,
      long newCredentials) {}
}
