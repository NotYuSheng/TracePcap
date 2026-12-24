package com.tracepcap.artifacts.service;

import com.tracepcap.analysis.spi.CredentialLookup;
import com.tracepcap.common.exception.ResourceNotFoundException;
import com.tracepcap.common.net.Endpoints;
import com.tracepcap.governance.AuditLogService;
import com.tracepcap.governance.PermissionAction;
import com.tracepcap.governance.PermissionService;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.UUID;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Reveals one captured password (#1528): only with {@link PermissionAction#REVEAL_CREDENTIALS},
 * and always into the audit log. The entry names the credential (protocol, user, server), never
 * the secret itself.
 */
@Service
@RequiredArgsConstructor
public class CredentialRevealService {

  private final PermissionService permissionService;
  private final CredentialLookup credentials;
  private final AuditLogService auditLog;

  @Transactional
  public String reveal(UUID fileId, long credentialId) {
    permissionService.require(PermissionAction.REVEAL_CREDENTIALS);
    CredentialLookup.Revealed r = credentials.secret(fileId, credentialId)
        .orElseThrow(() -> new ResourceNotFoundException("Credential", "id", credentialId));
    Map<String, Object> what = new LinkedHashMap<>();
    what.put("fileId", fileId.toString());
    what.put("protocol", r.protocol());
    what.put("username", r.username());
    what.put("server", Endpoints.of(r.serverIp(), r.serverPort()));
    auditLog.record("REVEAL_CREDENTIAL", "credential", fileId + "/" + credentialId, null, what);
    return r.secret();
  }
}
