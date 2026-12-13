package com.tracepcap.analysis.service;

import com.tracepcap.analysis.entity.HostOsFingerprintEntity;
import com.tracepcap.analysis.repository.HostOsFingerprintRepository;
import com.tracepcap.analysis.spi.OsFingerprintLookup;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

/**
 * Persists and reads each host's OS guess (#1487). The write is REQUIRES_NEW so a failure rolls
 * back only this write, and the caller catches it (as the LLDP writer does).
 */
@Service
@RequiredArgsConstructor
public class OsFingerprintStore implements OsFingerprintLookup {

  private final HostOsFingerprintRepository repository;

  /** Regenerates this file's guesses (re-analysis re-derives the same ones). */
  @Transactional(propagation = Propagation.REQUIRES_NEW)
  public void replaceForFile(UUID fileId, List<OsFingerprintResolverService.Guess> guesses) {
    repository.deleteByFileId(fileId);
    if (guesses.isEmpty()) return;
    repository.saveAll(guesses.stream()
        .map(g -> HostOsFingerprintEntity.builder()
            .fileId(fileId).ip(g.ip()).side(g.side().name())
            .osName(cut(g.name(), 100)).osFlavor(cut(g.flavor(), 100)).osClass(cut(g.osClass(), 10))
            .generic("g".equals(g.kind())).source(g.source()).confidence(g.confidence()).fuzzy(g.fuzzy())
            .signature(cut(g.signature(), 255)).matched(cut(g.matched(), 255)).packets(g.packets())
            .build())
        .toList());
  }

  @Override
  @Transactional(readOnly = true)
  public List<OsGuess> guessesFor(UUID fileId, String ip) {
    return repository.findByFileIdAndIpOrderByConfidenceDesc(fileId, ip).stream().map(OsFingerprintStore::toGuess).toList();
  }

  @Override
  @Transactional(readOnly = true)
  public List<OsGuess> guessesFor(UUID fileId) {
    return repository.findByFileId(fileId).stream().map(OsFingerprintStore::toGuess).toList();
  }

  static OsGuess toGuess(HostOsFingerprintEntity e) {
    return new OsGuess(e.getIp(), e.getSide(), e.getOsName(), e.getOsFlavor(), e.getOsClass(), e.isGeneric(),
        e.getSource(), e.getConfidence(), e.isFuzzy(), e.getSignature(), e.getMatched(), e.getPackets());
  }

  private static String cut(String s, int max) {
    return s == null || s.length() <= max ? s : s.substring(0, max);
  }
}
