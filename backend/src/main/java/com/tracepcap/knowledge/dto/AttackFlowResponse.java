package com.tracepcap.knowledge.dto;

import com.tracepcap.knowledge.service.AttackFlow;
import java.time.LocalDateTime;
import java.util.List;

/**
 * Each host's part in an attack, in time order (#1478): the ATT&CK tactics it took part in, from its
 * IDS alerts and the checks that name it. Busiest hosts first.
 */
public record AttackFlowResponse(List<AttackHostFlowResponse> hosts) {

  /** One host and its steps, earliest first. */
  public record AttackHostFlowResponse(String ip, List<String> tactics, List<AttackStepResponse> steps) {}

  /**
   * One step: a tactic (and technique, when known) with where its tag came from.
   *
   * @param source {@code CHECK}, {@code RULE} or {@code RULE_CLASS}
   * @param what the rule's signature or the check's headline
   * @param peer the other side of an alert
   * @param count the alerts or answers merged into it
   */
  public record AttackStepResponse(
      LocalDateTime first,
      LocalDateTime last,
      String tacticId,
      String tacticName,
      String techniqueId,
      String techniqueName,
      String source,
      String basis,
      String what,
      String peer,
      long count) {}

  public static AttackFlowResponse from(List<AttackFlow.HostFlow> flows) {
    return new AttackFlowResponse(flows.stream()
        .map(h -> new AttackHostFlowResponse(h.ip(), List.copyOf(h.tactics()), h.steps().stream()
            .map(s -> new AttackStepResponse(s.first(), s.last(), s.tag().tacticId(), s.tag().tacticName(),
                s.tag().techniqueId(), s.tag().techniqueName(), s.tag().source().name(), s.tag().basis(),
                s.what(), s.peer(), s.count()))
            .toList()))
        .toList());
  }
}
