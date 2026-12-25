package com.tracepcap.insights.service;

import com.tracepcap.analysis.spi.RoleLabelLookup;
import com.tracepcap.insights.repository.NodeRoleRepository;
import java.util.List;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/** Serves {@link RoleLabelLookup} from the node-role labels this module stores. */
@Component
@RequiredArgsConstructor
class RoleLabelLookupAdapter implements RoleLabelLookup {

  private final NodeRoleRepository roles;

  @Override
  @Transactional(readOnly = true)
  public List<RoleLabel> labelsFor(UUID fileId) {
    if (fileId == null) return List.of();
    return roles.findByFileId(fileId).stream()
        .filter(r -> r.getRoleLabel() != null && !r.getRoleLabel().isBlank())
        .map(r -> new RoleLabel(r.getEntityType(), r.getEntityKey(), r.getRoleLabel(),
            r.getRoleDescription(), r.isConfirmedByHuman(), r.getStaleSince() != null))
        .toList();
  }
}
