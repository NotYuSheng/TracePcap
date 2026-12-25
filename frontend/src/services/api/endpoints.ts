export const API_ENDPOINTS = {
  // Files (Upload/Download/List)
  UPLOAD_PCAP: '/files',
  FILES_LIST: '/files',
  FILE_METADATA: (fileId: string) => `/files/${fileId}`,
  FILE_FAVOURITE: (fileId: string) => `/files/${fileId}/favourite`,
  FILE_EXPIRY: (fileId: string) => `/files/${fileId}/expiry`,
  FILE_REANALYSES: (fileId: string) => `/files/${fileId}/reanalyses`,
  FILE_VERSIONS: (fileId: string) => `/files/${fileId}/versions`,
  FILE_DELETE: (fileId: string) => `/files/${fileId}`,
  FILE_DOWNLOAD: (fileId: string) => `/files/${fileId}/download`,
  /** Anonymised exports of a capture (#1485). */
  ANONYMISED_EXPORTS: (fileId: string) => `/files/${fileId}/anonymised-exports`,
  ANONYMISED_EXPORT: (id: string) => `/anonymised-exports/${id}`,
  ANONYMISED_EXPORT_DOWNLOAD: (id: string) => `/anonymised-exports/${id}/download`,
  ANONYMISED_EXPORT_MAPPING: (id: string) => `/anonymised-exports/${id}/mapping`,
  ANONYMISED_EXPORT_CONVERSATIONS: (id: string) => `/anonymised-exports/${id}/conversations`,
  FILES_MERGE: '/files/merge',

  // Analysis
  ANALYSIS_SUMMARY: (fileId: string) => `/analysis/${fileId}/summary`,
  ANALYSIS_PROGRESS: (fileId: string) => `/analysis/${fileId}/progress`,
  PROTOCOL_STATS: (fileId: string) => `/analysis/${fileId}/protocols`,
  // No /five-ws or /kill-chain endpoint exists. The five-Ws data ships as the `fiveWs` field of
  // the analysis summary above; there is no kill-chain equivalent.

  // Artifacts (#1528): everything a capture revealed, section by section
  ARTIFACTS: (fileId: string) => `/files/${fileId}/artifacts`,
  ARTIFACT_WEBSITES: (fileId: string) => `/files/${fileId}/artifacts/websites`,
  ARTIFACT_DNS_NAMES: (fileId: string) => `/files/${fileId}/artifacts/dns-names`,
  ARTIFACT_WEB_REQUESTS: (fileId: string) => `/files/${fileId}/artifacts/web-requests`,
  ARTIFACT_CERTIFICATES: (fileId: string) => `/files/${fileId}/artifacts/certificates`,
  ARTIFACT_USER_AGENTS: (fileId: string) => `/files/${fileId}/artifacts/user-agents`,
  ARTIFACT_CREDENTIALS: (fileId: string) => `/files/${fileId}/artifacts/credentials`,
  /** Reveals one captured password: needs Reveal captured passwords, and is audited. */
  ARTIFACT_CREDENTIAL_REVEAL: (fileId: string, credentialId: number) =>
    `/files/${fileId}/artifacts/credentials/${credentialId}/reveal`,

  // Host Classifications
  HOST_CLASSIFICATIONS: (fileId: string) => `/files/${fileId}/host-classifications`,
  WINDOWS_LOGONS: (fileId: string, ip: string) =>
    `/files/${fileId}/hosts/${encodeURIComponent(ip)}/windows-logons`,
  /** What a device advertised over mDNS, SSDP and WS-Discovery (#1458, #343, #1460). */
  SERVICE_ANNOUNCEMENTS: (fileId: string, ip: string) =>
    `/files/${fileId}/hosts/${encodeURIComponent(ip)}/service-announcements`,
  /** What a network device on a host announced about itself over LLDP/CDP (#1459). */
  LINK_ANNOUNCEMENTS: (fileId: string, ip: string) =>
    `/files/${fileId}/hosts/${encodeURIComponent(ip)}/link-announcements`,
  /** A network's own address entries layered on the default (#915 phase 4). */
  NETWORK_SUBNETS: (networkId: string) => `/monitor/networks/${networkId}/subnets`,
  NETWORK_SUBNET: (networkId: string, subnetId: number) => `/monitor/networks/${networkId}/subnets/${subnetId}`,
  NETWORK_PRIVATE_RANGES: (networkId: string) => `/monitor/networks/${networkId}/custom-private-ranges`,
  NETWORK_PRIVATE_RANGE: (networkId: string, id: number) => `/monitor/networks/${networkId}/custom-private-ranges/${id}`,
  /** A network's devices across its snapshots, by MAC (#918 slice 4). */
  NETWORK_DEVICES: (networkId: string) => `/monitor/networks/${networkId}/devices`,
  NETWORK_DEVICE_COUNTS: (networkId: string) => `/monitor/networks/${networkId}/device-counts`,
  // A monitored network's artifacts across its snapshots (#1536).
  NETWORK_ARTIFACTS: (networkId: string) => `/monitor/networks/${networkId}/artifacts`,
  NETWORK_ARTIFACT_WEBSITES: (networkId: string) => `/monitor/networks/${networkId}/artifacts/websites`,
  NETWORK_ARTIFACT_CERTIFICATES: (networkId: string) =>
    `/monitor/networks/${networkId}/artifacts/certificates`,
  NETWORK_ARTIFACT_USER_AGENTS: (networkId: string) =>
    `/monitor/networks/${networkId}/artifacts/user-agents`,
  NETWORK_ARTIFACT_DNS_NAMES: (networkId: string) =>
    `/monitor/networks/${networkId}/artifacts/dns-names`,
  NETWORK_ARTIFACT_WEB_REQUESTS: (networkId: string) =>
    `/monitor/networks/${networkId}/artifacts/web-requests`,
  NETWORK_ARTIFACT_FILES: (networkId: string) => `/monitor/networks/${networkId}/artifacts/files`,
  NETWORK_ARTIFACT_CREDENTIALS: (networkId: string) =>
    `/monitor/networks/${networkId}/artifacts/credentials`,
  NETWORK_ARTIFACT_CREDENTIAL_REVEAL: (networkId: string) =>
    `/monitor/networks/${networkId}/artifacts/credentials/reveal`,
  NETWORK_DEVICE_LINK_SUGGESTIONS: (networkId: string) => `/monitor/networks/${networkId}/device-link-suggestions`,
  NETWORK_DEVICE_LINKS: (networkId: string) => `/monitor/networks/${networkId}/device-links`,
  NETWORK_DEVICE_LINK: (networkId: string, linkId: number) => `/monitor/networks/${networkId}/device-links/${linkId}`,
  NETWORK_ORG_RULES: (networkId: string) => `/monitor/networks/${networkId}/ip-org-rules`,
  NETWORK_ORG_RULE: (networkId: string, id: number) => `/monitor/networks/${networkId}/ip-org-rules/${id}`,
  /** The networks a capture holds, told apart by their DHCP leases (#462). */
  FILE_NETWORK_SEGMENTS: (fileId: string) => `/files/${fileId}/network-segments`,
  FILE_PACKETS: (fileId: string) => `/files/${fileId}/packets`,
  FILE_NETWORK_MAP_EDITS: (fileId: string) => `/files/${fileId}/network-map-edits`,
  /** Named arrangements of the map (#1685): saved copies the analyst can apply. */
  FILE_NETWORK_MAP_ARRANGEMENTS: (fileId: string) => `/files/${fileId}/network-map-arrangements`,
  FILE_NETWORK_MAP_ARRANGEMENT: (fileId: string, id: string) =>
    `/files/${fileId}/network-map-arrangements/${id}`,
  /** Devices that moved to another address within a capture (same MAC, a new address). */
  FILE_DEVICE_MOVES: (fileId: string) => `/files/${fileId}/device-moves`,
  /** Every address more than one device held, with each device's classification (#918 slice 2). */
  FILE_OCCUPANCIES: (fileId: string) => `/files/${fileId}/occupancies`,
  /** Which devices held an address when, and the analyst's split/merge decisions (#918). */
  HOST_OCCUPANCIES: (fileId: string, ip: string) =>
    `/files/${fileId}/hosts/${encodeURIComponent(ip)}/occupancies`,
  HOST_OCCUPANCY_DECISIONS: (fileId: string, ip: string) =>
    `/files/${fileId}/hosts/${encodeURIComponent(ip)}/occupancy-decisions`,
  HOST_OCCUPANCY_DECISION: (fileId: string, ip: string, decisionId: number) =>
    `/files/${fileId}/hosts/${encodeURIComponent(ip)}/occupancy-decisions/${decisionId}`,
  /** Deterministic answers to the standard investigation questions (#813). */
  ANSWERS: (fileId: string) => `/files/${fileId}/answers`,
  CAPTURE_QUALITY: (fileId: string) => `/files/${fileId}/capture-quality`,
  /** Goal-driven autonomous investigation report — producers plus pivots (#819). */
  INVESTIGATION: (fileId: string) => `/files/${fileId}/investigation`,
  /** The capture's ATT&CK techniques as an ATT&CK Navigator layer file (#1480). */
  ATTACK_NAVIGATOR_LAYER: (fileId: string) => `/files/${fileId}/attack-navigator-layer`,
  INDICATORS: (fileId: string) => `/files/${fileId}/indicators`,
  TLS_FINDINGS: (fileId: string) => `/files/${fileId}/tls-findings`,
  INDICATORS_CSV: (fileId: string) => `/files/${fileId}/indicators/csv`,
  INDICATORS_JSON: (fileId: string) => `/files/${fileId}/indicators/json`,
  INDICATORS_STIX: (fileId: string) => `/files/${fileId}/indicators/stix-bundle`,
  /** For sensors (#1698): a Zeek Intel file, and plain block lists of addresses or domains. */
  INDICATORS_ZEEK_INTEL: (fileId: string) => `/files/${fileId}/indicators/zeek-intel`,
  INDICATORS_BLOCKLIST: (fileId: string, kind: 'addresses' | 'domains') =>
    `/files/${fileId}/indicators/blocklist/${kind}`,
  /** One host's honeypot role, with no signal too, so an analyst can mark any host. */
  HONEYPOT_ROLE: (fileId: string, ip: string) => `/files/${fileId}/honeypots/${encodeURIComponent(ip)}`,
  HOST_IDENTITIES: (fileId: string) => `/files/${fileId}/host-identities`,
  /** Full explainable classification (verdict + evidence axes) for one host. */
  HOST_IDENTITY_EVIDENCE: (fileId: string, ip: string) =>
    `/files/${fileId}/hosts/${encodeURIComponent(ip)}/identity`,

  // Adjudication overrides + evidence (generic: any question, keyed by Adjudicator.question())
  ADJUDICATION_OVERRIDE: (fileId: string, question: string, entityKey: string) =>
    `/files/${fileId}/adjudications/${question}/${encodeURIComponent(entityKey)}/override`,
  ADJUDICATION_EVIDENCE: (fileId: string, question: string, entityKey: string) =>
    `/files/${fileId}/adjudications/${question}/${encodeURIComponent(entityKey)}/evidence`,
  ADJUDICATION_EVIDENCE_ITEM: (fileId: string, question: string, entityKey: string, evidenceId: number) =>
    `/files/${fileId}/adjudications/${question}/${encodeURIComponent(entityKey)}/evidence/${evidenceId}`,

  // Conversations
  CONVERSATIONS: (fileId: string) => `/conversations/${fileId}`,
  ENTITY_STATS: (fileId: string) => `/conversations/${fileId}/entity-stats`,
  CONVERSATION_DETAIL: (conversationId: string) => `/conversations/detail/${conversationId}`,
  /** A conversation's traffic over its own time, bucketed (#430). */
  CONVERSATION_ACTIVITY: (conversationId: string) => `/conversations/detail/${conversationId}/activity`,
  CONVERSATIONS_EXPORT: (fileId: string) => `/conversations/${fileId}/export`,
  CONVERSATIONS_PCAP_EXPORT: (fileId: string) => `/conversations/${fileId}/export-pcap`,
  CONVERSATION_PCAP_EXPORT: (conversationId: string) =>
    `/conversations/detail/${conversationId}/export-pcap`,
  SECURITY_ALERTS: (fileId: string) => `/files/${fileId}/security-alerts`,
  RISK_TYPES: (fileId: string) => `/conversations/${fileId}/risk-types`,
  DISTINCT_IPS: (fileId: string) => `/conversations/${fileId}/distinct-ips`,
  DISTINCT_APPS: (fileId: string) => `/conversations/${fileId}/distinct-apps`,
  DISTINCT_PROTOCOLS: (fileId: string) => `/conversations/${fileId}/distinct-protocols`,

  // Timeline
  TIMELINE_DATA: (fileId: string) => `/timeline/${fileId}`,
  /** `start`/`end` are ISO-8601 timestamps — TimelineController parses them with LocalDateTime. */
  TIMELINE_RANGE: (fileId: string, start: string, end: string) =>
    `/timeline/${fileId}/range?start=${encodeURIComponent(start)}&end=${encodeURIComponent(end)}`,

  // Story
  STORIES: '/stories',
  // AI work in the background: started from its own resource, checked on here.
  AI_JOBS: '/ai-jobs',
  AI_JOB: (jobId: string) => `/ai-jobs/${jobId}`,
  AI_JOB_CANCEL: (jobId: string) => `/ai-jobs/${jobId}/cancel`,
  STORY_JOBS: (fileId: string) => `/files/${fileId}/story-jobs`,
  GET_STORY: (storyId: string) => `/stories/${storyId}`,
  GET_STORY_BY_FILE: (fileId: string) => `/stories?fileId=${fileId}`,
  ASK_STORY: (storyId: string) => `/stories/${storyId}/questions`,

  // Filter Generator
  GENERATE_FILTER: (fileId: string) => `/filter/${fileId}/generate`,
  EXECUTE_FILTER: (fileId: string) => `/filter/${fileId}/execute`,

  // Extracted Files
  EXTRACTED_FILES: (fileId: string) => `/files/${fileId}/extractions`,
  EXTRACTED_FILES_WARNINGS: (fileId: string) => `/files/${fileId}/extractions/warnings`,
  EXTRACTED_FILE_DOWNLOAD: (fileId: string, extractionId: string) =>
    `/files/${fileId}/extractions/${extractionId}/download`,
  /** A captured page or email as it was shown, sanitised (#1490). */
  EXTRACTED_FILE_RENDERED_VIEW: (fileId: string, extractionId: string) =>
    `/files/${fileId}/extractions/${extractionId}/rendered-view`,
  EXTRACTED_FILE_PREVIEW: (fileId: string, extractionId: string) =>
    `/files/${fileId}/extractions/${extractionId}/preview`,

  // Network Cluster
  NETWORK_INTELLIGENCE_CLUSTERS: (fileId: string, groupBy: string) =>
    `/clusters/${fileId}/graph?groupBy=${groupBy}`,
  NETWORK_INTELLIGENCE_TOP_HOSTS: (fileId: string, sortBy: string, limit: number) =>
    `/clusters/${fileId}/top-hosts?sortBy=${sortBy}&limit=${limit}`,
  NETWORK_INTELLIGENCE_DNS_SERVERS: (fileId: string) =>
    `/clusters/${fileId}/dns-servers`,
  NETWORK_INTELLIGENCE_DNS_LOG: (fileId: string, serverIp: string) =>
    `/clusters/${fileId}/dns/${encodeURIComponent(serverIp)}`,
  NETWORK_INTELLIGENCE_WEB_SERVERS: (fileId: string) =>
    `/clusters/${fileId}/web-servers`,
  NETWORK_INTELLIGENCE_WEB_DETAIL: (fileId: string, serverIp: string) =>
    `/clusters/${fileId}/web/${encodeURIComponent(serverIp)}`,
  NETWORK_INTELLIGENCE_PACKET_LOCATION: (fileId: string, packetNumber: number) =>
    `/clusters/${fileId}/packet-location/${packetNumber}`,

  // Conversation Tracer
  TRACER_STEPS: (conversationId: string) => `/tracer/${conversationId}/steps`,
  TRACER_PEERS: (conversationId: string) => `/tracer/${conversationId}/peers`,
  TRACER_EXPLAIN: (conversationId: string) => `/tracer/${conversationId}/explanations`,
  TRACER_EXPLANATION_JOBS: (conversationId: string) => `/tracer/${conversationId}/explanation-jobs`,

  // IP Org Rules (Network Labels)

  // Custom private ranges
  CUSTOM_PRIVATE_RANGES: '/custom-private-ranges',
  CUSTOM_PRIVATE_RANGE_DELETE: (id: number) => `/custom-private-ranges/${id}`,

  // System
  SYSTEM_TIME: '/system/time',
  SYSTEM_LIMITS: '/system/limits',
  LLM_TEST: '/system/llm/test',
  LLM_MODELS: '/system/llm/models',
  SYSTEM_SURICATA: '/system/suricata',
  PROTOCOL_USAGE: '/protocol-usage',
  PROTOCOL_USAGE_CAPTURES: (appName: string) => `/protocol-usage/${encodeURIComponent(appName)}/captures`,
  SYSTEM_SETTINGS: '/system/settings',
  SYSTEM_SETTING: (key: string) => `/system/settings/${key}`,
  PREFERENCES: '/preferences',
  ME: '/me',
  PERMISSIONS: '/permissions',
  ROLES: '/roles',
  ROLE: (key: string) => `/roles/${encodeURIComponent(key)}`,
  AUDIT_LOG: '/audit-log',
  USERS: '/users',
  NETWORK_MEMBERSHIPS: '/network-memberships',
  STALE_CAPTURES: '/detection-rules/stale-captures',
  DETECTION_RULES: '/detection-rules',
  DETECTION_RULE: (id: string) => `/detection-rules/${id}`,
  DETECTION_RULES_EXPORT: '/detection-rules/export',
  DETECTION_RULES_IMPORT: '/detection-rules/import',
  DETECTION_RULES_STATUS: '/detection-rules/status',
  CAPTURE_DETECTION_RULES: (fileId: string) => `/files/${fileId}/detection-rules`,
  NETWORK_DETECTION_RULES: (networkId: string) => `/monitor/networks/${networkId}/detection-rules`,
  FILE_NETWORKS: (fileId: string) => `/files/${fileId}/networks`,
  NETWORK_RULE_SUPPRESSIONS: (networkId: string) => `/monitor/networks/${networkId}/detection-rules/suppressions`,
  NETWORK_RULE_SUPPRESSION: (networkId: string, ruleId: string) =>
    `/monitor/networks/${networkId}/detection-rules/suppressions/${ruleId}`,
  DETECTION_RULE_PREVIEWS: '/detection-rules/previews',
  DETECTION_RULE_PROMOTIONS: (id: string) => `/detection-rules/${id}/promotions`,
  FILE_RULE_STATUS: (fileId: string) => `/files/${fileId}/rule-status`,
  RULE_REAPPLY_JOBS: '/rule-reapply-jobs',
  RULE_REAPPLY_JOB: (id: string) => `/rule-reapply-jobs/${id}`,

  // Report
  REPORT_DOWNLOAD: (fileId: string) => `/files/${fileId}/report`,
  COMPARE_REPORT_DOWNLOAD: '/files/compare/report',

  // Entity Notes
  ENTITY_NOTE: (entityType: string, entityKey: string) =>
    `/entity-notes?entityType=${encodeURIComponent(entityType)}&entityKey=${encodeURIComponent(entityKey)}`,
  ENTITY_NOTE_UPSERT: '/entity-notes',
  ENTITY_NOTE_HISTORY: (entityType: string, entityKey: string) =>
    `/entity-notes/history?entityType=${encodeURIComponent(entityType)}&entityKey=${encodeURIComponent(entityKey)}`,
} as const;

export const MONITOR_ENDPOINTS = {
  NETWORKS: '/monitor/networks',
  NETWORK: (id: string) => `/monitor/networks/${id}`,
  NETWORK_SETTINGS: (id: string) => `/monitor/networks/${id}/settings`,
  /** One network as a portable bundle (#482). */
  NETWORK_BUNDLE: (id: string) => `/monitor/networks/${id}/bundle`,
  /** The bundle with its captures, as a tar. */
  NETWORK_BUNDLE_ARCHIVE: (id: string) => `/monitor/networks/${id}/bundle-archive`,
  NETWORK_IMPORTS: '/monitor/network-imports',
  SNAPSHOTS: (networkId: string) => `/monitor/networks/${networkId}/snapshots`,
  /** The hosts that moved the most in a snapshot, each against its usual (#429). */
  TOP_TALKERS: (networkId: string, snapshotId: string) =>
    `/monitor/networks/${networkId}/snapshots/${snapshotId}/top-talkers`,
  SNAPSHOT: (networkId: string, snapshotId: string) =>
    `/monitor/networks/${networkId}/snapshots/${snapshotId}`,
  CHANGES: (networkId: string) => `/monitor/networks/${networkId}/changes`,
  ATTACK_TECHNIQUES: (networkId: string) => `/monitor/networks/${networkId}/attack-techniques`,
  CHANGE: (networkId: string, eventId: string) => `/monitor/networks/${networkId}/changes/${eventId}`,
  BASELINE_DEFINITIONS: (networkId: string) =>
    `/monitor/networks/${networkId}/baseline/definitions`,
  EXTERNAL_EVENTS: (networkId: string) => `/monitor/networks/${networkId}/external-events`,
  EXTERNAL_EVENT: (networkId: string, eventId: string) =>
    `/monitor/networks/${networkId}/external-events/${eventId}`,
  ANNOTATIONS: (networkId: string) => `/monitor/networks/${networkId}/annotations`,
  ANNOTATION: (networkId: string, annotationId: string) =>
    `/monitor/networks/${networkId}/annotations/${annotationId}`,
  /** The network's story over a range of captures (the Story tab): POST a job, GET the latest. */
  STORY_JOBS: (networkId: string) => `/monitor/networks/${networkId}/story-jobs`,
  STORY_LATEST: (networkId: string) => `/monitor/networks/${networkId}/stories/latest`,
  /** A capture's start time set by hand (#359): PUT to set, DELETE to go back to its own. */
  SNAPSHOT_START_TIME: (networkId: string, snapshotId: string) =>
    `/monitor/networks/${networkId}/snapshots/${snapshotId}/start-time`,
  SNAPSHOT_PATCH: (networkId: string, snapshotId: string) =>
    `/monitor/networks/${networkId}/snapshots/${snapshotId}`,
};

export const SUBNET_ENDPOINTS = {
  SUBNETS: '/subnets',
  SUBNET_DELETE: (id: number) => `/subnets/${id}`,
  SUBNET_DETECT: (fileId: string) => `/subnets/detect?fileId=${fileId}`,
  SUBNET_DETECT_NETWORK: (networkId: string) => `/subnets/detect/network?networkId=${networkId}`,
  SUBNET_SAVE_DETECTED: '/subnets/detected',
  SUBNET_LABEL_JOBS: (id: number) => `/subnets/${id}/label-suggestion-jobs`,
  SUBNET_SUGGEST_LABEL: (id: number, networkId?: string, fileId?: string) => {
    const p = new URLSearchParams();
    if (networkId) p.set('networkId', networkId);
    if (fileId) p.set('fileId', fileId);
    const q = p.toString();
    return `/subnets/${id}/suggest-label${q ? `?${q}` : ''}`;
  },
  SUBNET_HISTORY: (id: number, networkId: string) =>
    `/subnets/${id}/history?networkId=${networkId}`,
  SUBNET_DISMISS_STALENESS: (id: number, networkId?: string) =>
    `/subnets/${id}/dismiss-staleness${networkId ? `?networkId=${networkId}` : ''}`,
  SUBNET_OVERLAPS: (networkId: string) => `/subnets/overlaps?networkId=${networkId}`,
};

export const INSIGHTS_ENDPOINTS = {
  NODE_ROLE: (fileId: string, entityType: string, entityKey: string) =>
    `/node-roles?fileId=${fileId}&entityType=${encodeURIComponent(entityType)}&entityKey=${encodeURIComponent(entityKey)}`,
  /** All confirmed roles in a file — bulk read for graph-wide node labels. */
  NODE_ROLES_BY_FILE: (fileId: string) => `/files/${fileId}/node-roles`,
  NODE_ROLE_UPSERT: '/node-roles',
  NODE_ROLE_DELETE: (fileId: string, entityType: string, entityKey: string) =>
    `/node-roles?fileId=${fileId}&entityType=${encodeURIComponent(entityType)}&entityKey=${encodeURIComponent(entityKey)}`,
  ROLE_SUGGESTION_JOBS: '/node-roles/suggestion-jobs',
  NODE_ROLE_SUGGEST: (entityType: string, entityKey: string, fileId: string) =>
    `/node-roles/suggest?entityType=${encodeURIComponent(entityType)}&entityKey=${encodeURIComponent(entityKey)}&fileId=${fileId}`,
  NODE_ROLE_SUGGEST_PREVIEW: (entityType: string, entityKey: string, fileId: string) =>
    `/node-roles/suggest-preview?entityType=${encodeURIComponent(entityType)}&entityKey=${encodeURIComponent(entityKey)}&fileId=${fileId}`,
  NODE_ROLE_DISMISS_STALENESS: (fileId: string, entityType: string, entityKey: string) =>
    `/node-roles/dismiss-staleness?fileId=${fileId}&entityType=${encodeURIComponent(entityType)}&entityKey=${encodeURIComponent(entityKey)}`,
};
