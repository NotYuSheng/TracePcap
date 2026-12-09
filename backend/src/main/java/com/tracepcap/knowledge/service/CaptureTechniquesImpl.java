package com.tracepcap.knowledge.service;

import com.tracepcap.monitor.spi.CaptureTechniques;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;

/** A capture's techniques for Monitor (#1482): the ATT&amp;CK tab's tags, by technique. */
@Service
@RequiredArgsConstructor
public class CaptureTechniquesImpl implements CaptureTechniques {

  private final AttackOverview overview;

  @Override
  public List<SeenTechnique> forFile(UUID fileId) {
    return fromTactics(overview.tactics(fileId));
  }

  /** Board-free seam: one entry per technique, its tactics in matrix order, its first given name. */
  static List<SeenTechnique> fromTactics(List<CategoryCoverage.CategoryStatus> tactics) {
    Map<String, Set<String>> tacticsOf = new LinkedHashMap<>();
    Map<String, String> names = new LinkedHashMap<>();
    for (var status : tactics) {
      for (var e : status.techniques()) {
        String id = e.tag().techniqueId();
        if (id == null) continue;
        tacticsOf.computeIfAbsent(id, k -> new LinkedHashSet<>()).add(e.tag().tacticId());
        if (e.tag().techniqueName() != null) names.putIfAbsent(id, e.tag().techniqueName());
      }
    }
    List<SeenTechnique> out = new ArrayList<>();
    tacticsOf.forEach((id, ts) -> out.add(new SeenTechnique(id, List.copyOf(ts), names.get(id))));
    return out;
  }
}
