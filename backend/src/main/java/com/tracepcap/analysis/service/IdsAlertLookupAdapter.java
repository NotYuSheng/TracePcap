package com.tracepcap.analysis.service;

import com.tracepcap.analysis.entity.IdsAlertEntity;
import com.tracepcap.analysis.repository.IdsAlertRepository;
import com.tracepcap.analysis.spi.IdsAlertLookup;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

@Component
@RequiredArgsConstructor
class IdsAlertLookupAdapter implements IdsAlertLookup {

  private final IdsAlertRepository repository;
  private final com.tracepcap.analysis.repository.SuricataAnomalyRepository anomalies;
  private final com.tracepcap.analysis.repository.IdsAlertCountRepository counts;

  @Override
  @Transactional(readOnly = true)
  public List<AlertCount> countsForFile(UUID fileId) {
    return counts.findByFileId(fileId).stream().map(IdsAlertLookupAdapter::count).toList();
  }

  @Override
  @Transactional(readOnly = true)
  public java.util.Optional<AlertCount> countFor(UUID conversationId) {
    return counts.findById(conversationId).map(IdsAlertLookupAdapter::count);
  }

  private static AlertCount count(com.tracepcap.analysis.entity.IdsAlertCountEntity c) {
    return new AlertCount(c.getConversationId(), c.getSrcIp(), c.getDstIp(), c.getTotal(), c.getKept());
  }

  @Override
  @Transactional(readOnly = true)
  public List<AnomalyFacts> anomaliesFor(UUID conversationId) {
    return anomalies.findByConversationIdOrderByTimeAsc(conversationId).stream()
        .map(a -> new AnomalyFacts(a.getTime(), a.getSrcIp(), a.getDstIp(), a.getType(), a.getLayer(),
            a.getAppProto(), a.getEvent()))
        .toList();
  }

  @Override
  @Transactional(readOnly = true)
  public List<IdsAlertFacts> forConversation(UUID conversationId) {
    return repository.findByConversationIdOrderByAlertTimeAsc(conversationId).stream()
        .map(IdsAlertLookupAdapter::facts)
        .toList();
  }

  @Override
  @Transactional(readOnly = true)
  public List<IdsAlertFacts> forFile(UUID fileId) {
    return repository.findByFileIdOrderByAlertTimeAsc(fileId).stream()
        .map(IdsAlertLookupAdapter::facts)
        .toList();
  }

  @Override
  public List<SignatureCount> countsBySignature(UUID fileId) {
    return repository.countBySignature(fileId).stream()
        .map(r -> new SignatureCount(((Number) r[0]).longValue(), (String) r[1], (String) r[2],
            ((Number) r[3]).longValue()))
        .toList();
  }

  @Override
  public List<PairCount> countsByPair(UUID fileId, int perRule, int total) {
    return repository.countByPair(fileId, perRule, total).stream()
        .map(r -> new PairCount(((Number) r[0]).longValue(), (String) r[1], (String) r[2], (String) r[3],
            (String) r[4], time(r[5]), time(r[6]), ((Number) r[7]).longValue()))
        .toList();
  }

  /** A native query's timestamp, whichever type the driver hands back. */
  private static java.time.LocalDateTime time(Object v) {
    if (v instanceof java.time.LocalDateTime t) return t;
    if (v instanceof java.sql.Timestamp t) return t.toLocalDateTime();
    return null;
  }

  @Override
  public List<AlertEndpoints> endpointsInvolving(UUID fileId, java.util.Collection<String> ips) {
    if (ips.isEmpty()) return List.of();
    return com.tracepcap.common.db.InBatches.of(ips, b -> repository.endpointsInvolving(fileId, b)).stream()
        .map(r -> new AlertEndpoints((String) r[0], (Integer) r[1], (String) r[2], (Integer) r[3]))
        .distinct().toList();
  }

  static IdsAlertFacts facts(IdsAlertEntity e) {
    return new IdsAlertFacts(
        e.getConversationId(), e.getAlertTime(), e.getSrcIp(), e.getSrcPort(), e.getDstIp(),
        e.getDstPort(), e.getSid(), e.getRev(), e.getSignature(), e.getCategory(), e.getSeverity(),
        e.getSignatureSeverity(), e.getConfidence(), e.getAttackTarget(),
        e.getMetadata() == null ? Map.of() : e.getMetadata(), e.getHttpMethod(), e.getHttpHost(),
        e.getHttpUrl(), e.getHttpUserAgent(), e.getHttpStatus());
  }
}
