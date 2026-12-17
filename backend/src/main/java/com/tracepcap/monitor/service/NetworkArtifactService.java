package com.tracepcap.monitor.service;

import com.tracepcap.analysis.spi.ConversationArtifactLookup;
import com.tracepcap.analysis.spi.CredentialLookup;
import com.tracepcap.artifacts.service.CredentialRevealService;
import com.tracepcap.common.db.CaptureSpread;
import com.tracepcap.common.dto.PagedResponse;
import com.tracepcap.common.exception.ResourceNotFoundException;
import com.tracepcap.common.time.ServerTime;
import com.tracepcap.extraction.service.ExtractedFileArtifacts;
import com.tracepcap.hostlog.service.HostLogArtifacts;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.NetworkCertificate;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.NetworkCredential;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.NetworkDnsName;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.RevealLoginRequest;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.RevealedLogin;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.RevealedSecretInCapture;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.NetworkFile;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.NetworkWebRequest;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.NetworkUserAgent;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.NetworkWebsite;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.ArtifactSeen;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.ArtifactSnapshot;
import com.tracepcap.monitor.dto.NetworkArtifactDtos.NetworkArtifactSummary;
import com.tracepcap.monitor.entity.NetworkSnapshotEntity;
import com.tracepcap.monitor.repository.NetworkRepository;
import com.tracepcap.monitor.repository.NetworkSnapshotRepository;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.BiFunction;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * A monitored network's artifacts across its snapshots (#1536): the websites, server certificates,
 * user agents, DNS lookups, web requests and files its captures revealed, each with the snapshots it was seen in. The captures'
 * own rows are read in place (one query per page, over every snapshot), never copied.
 */
@Service
@RequiredArgsConstructor
public class NetworkArtifactService {

  private final NetworkRepository networks;
  private final NetworkSnapshotRepository snapshots;
  private final ConversationArtifactLookup artifacts;
  private final HostLogArtifacts hostLogs;
  private final ExtractedFileArtifacts files;
  private final CredentialLookup credentials;
  private final CredentialRevealService credentialReveal;

  /** The network's snapshots, oldest first, as the timeline orders them. */
  private List<ArtifactSnapshot> chain(UUID networkId) {
    if (!networks.existsById(networkId)) throw new ResourceNotFoundException("Network not found: " + networkId);
    return snapshots.findByNetworkIdWithFileOrderBySnapshotOrderAsc(networkId).stream()
        .map(NetworkArtifactService::ref)
        .toList();
  }

  private static ArtifactSnapshot ref(NetworkSnapshotEntity s) {
    var f = s.getFile();
    return new ArtifactSnapshot(s.getId(), s.getSnapshotOrder(), f.getId(), f.getFileName(),
        f.getStartTime() == null ? null : ServerTime.toInstant(f.getStartTime()));
  }

  private static ArtifactSeen seen(List<ArtifactSnapshot> chain, CaptureSpread spread) {
    return new ArtifactSeen(chain.get(spread.first()), chain.get(spread.last()), spread.seenIn(), chain.size(),
        spread.first() == chain.size() - 1);
  }

  private static List<UUID> fileIds(List<ArtifactSnapshot> chain) {
    return chain.stream().map(ArtifactSnapshot::fileId).toList();
  }

  private static <A, D> PagedResponse<D> map(
      PagedResponse<A> page, List<ArtifactSnapshot> chain, BiFunction<A, List<ArtifactSnapshot>, D> f) {
    return PagedResponse.of(
        page.getData().stream().map(a -> f.apply(a, chain)).toList(),
        page.getTotal(), page.getPage(), page.getPageSize());
  }

  @Transactional(readOnly = true)
  public NetworkArtifactSummary summary(UUID networkId) {
    List<ArtifactSnapshot> chain = chain(networkId);
    var c = artifacts.countsAcross(fileIds(chain));
    var d = hostLogs.countsAcross(fileIds(chain));
    var f = files.countsAcross(fileIds(chain));
    var k = credentials.countsAcross(fileIds(chain));
    return new NetworkArtifactSummary(chain.size(), chain.isEmpty() ? null : chain.get(chain.size() - 1),
        c.websites(), c.newWebsites(), c.certificates(), c.newCertificates(), c.userAgents(), c.newUserAgents(),
        d.dnsNames(), d.newDnsNames(), d.webRequests(), d.newWebRequests(), f.files(), f.newFiles(), f.malicious(),
        k.credentials(), k.newCredentials());
  }

  @Transactional(readOnly = true)
  public PagedResponse<NetworkWebsite> websites(UUID networkId, String q, boolean newOnly, int page, int pageSize) {
    List<ArtifactSnapshot> chain = chain(networkId);
    return map(artifacts.websitesAcross(fileIds(chain), q, newOnly, page, pageSize), chain,
        (a, ch) -> new NetworkWebsite(a.website(), seen(ch, a.spread())));
  }

  @Transactional(readOnly = true)
  public PagedResponse<NetworkCertificate> certificates(
      UUID networkId, String q, boolean newOnly, int page, int pageSize) {
    List<ArtifactSnapshot> chain = chain(networkId);
    return map(artifacts.certificatesAcross(fileIds(chain), q, newOnly, page, pageSize), chain,
        (a, ch) -> new NetworkCertificate(a.certificate(), seen(ch, a.spread())));
  }

  @Transactional(readOnly = true)
  public PagedResponse<NetworkUserAgent> userAgents(
      UUID networkId, String q, boolean newOnly, int page, int pageSize) {
    List<ArtifactSnapshot> chain = chain(networkId);
    return map(artifacts.userAgentsAcross(fileIds(chain), q, newOnly, page, pageSize), chain,
        (a, ch) -> new NetworkUserAgent(a.userAgent(), seen(ch, a.spread())));
  }

  @Transactional(readOnly = true)
  public PagedResponse<NetworkDnsName> dnsNames(UUID networkId, String q, boolean newOnly, int page, int pageSize) {
    List<ArtifactSnapshot> chain = chain(networkId);
    return map(hostLogs.dnsNamesAcross(fileIds(chain), q, newOnly, page, pageSize), chain,
        (a, ch) -> new NetworkDnsName(a.dnsName(), seen(ch, a.spread())));
  }

  @Transactional(readOnly = true)
  public PagedResponse<NetworkWebRequest> webRequests(
      UUID networkId, String q, boolean newOnly, int page, int pageSize) {
    List<ArtifactSnapshot> chain = chain(networkId);
    return map(hostLogs.webRequestsAcross(fileIds(chain), q, newOnly, page, pageSize), chain,
        (a, ch) -> new NetworkWebRequest(a.webRequest(), seen(ch, a.spread())));
  }

  @Transactional(readOnly = true)
  public PagedResponse<NetworkFile> files(UUID networkId, String q, boolean newOnly, int page, int pageSize) {
    List<ArtifactSnapshot> chain = chain(networkId);
    return map(files.filesAcross(fileIds(chain), q, newOnly, page, pageSize), chain,
        (a, ch) -> new NetworkFile(a.file(), seen(ch, a.spread())));
  }

  @Transactional(readOnly = true)
  public PagedResponse<NetworkCredential> credentials(
      UUID networkId, String q, boolean newOnly, int page, int pageSize) {
    List<ArtifactSnapshot> chain = chain(networkId);
    return map(credentials.credentialsAcross(fileIds(chain), q, newOnly, page, pageSize), chain,
        (a, ch) -> new NetworkCredential(a.credential(), seen(ch, a.spread())));
  }

  /**
   * Every secret one login sent across the network's captures (#1536). Each stored credential is
   * read through the capture's own reveal, so the permission check and the audit entry are the
   * same as revealing it there: one entry per credential read, naming its capture.
   */
  @Transactional
  public RevealedLogin reveal(UUID networkId, RevealLoginRequest r) {
    List<ArtifactSnapshot> chain = chain(networkId);
    Map<UUID, ArtifactSnapshot> byFile = new HashMap<>();
    chain.forEach(c -> byFile.put(c.fileId(), c));
    var login = new CredentialLookup.LoginKey(r.protocol(), r.serverIp(), r.serverPort(), r.username(), r.secretKind());
    List<CredentialLookup.Occurrence> found = credentials.occurrences(fileIds(chain), login);
    if (found.isEmpty()) throw new ResourceNotFoundException("No such login on this network");
    // Same capture and same secret: one line, counts added, the best outcome kept.
    Map<String, RevealedSecretInCapture> merged = new LinkedHashMap<>();
    for (CredentialLookup.Occurrence o : found) {
      String secret = credentialReveal.reveal(o.fileId(), o.credentialId());
      merged.merge(o.fileId() + "\u0000" + secret,
          new RevealedSecretInCapture(byFile.get(o.fileId()), secret, o.outcome(), o.count()),
          (a, b) -> new RevealedSecretInCapture(a.snapshot(), a.secret(), better(a.outcome(), b.outcome()),
              a.sent() + b.sent()));
    }
    return new RevealedLogin(List.copyOf(merged.values()));
  }

  private static String better(String a, String b) {
    if ("ACCEPTED".equals(a) || "ACCEPTED".equals(b)) return "ACCEPTED";
    if ("REFUSED".equals(a) || "REFUSED".equals(b)) return "REFUSED";
    return a;
  }
}
