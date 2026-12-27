import { displayTimeZone } from '@/utils/formatters/time';
import { apiClient } from '@/services/api/client';
import { directApiUrl } from '@/services/api/directUrl';
import { API_ENDPOINTS } from '@/services/api/endpoints';
import { parseDateTime } from '@/utils/dateUtils';
import type {
  AccountAtTime,
  Conversation,
  ConversationGeoInfo,
  NetworkEndpoint,
  Protocol,
  PaginatedResponse,
  TlsCertificate,
  Packet,
  HostClassification,
  HostIdentity,
  HostIdentityEvidence,
  IdsAlert,
  ProtocolAnomaly,
} from '@/types';
import type {
  ConversationFacetCounts,
  ConversationFilters,
  LinkAnnouncement,
  ServiceAnnouncement,
  AttackOption,
  WindowsLogon,
} from '../types';

// Backend response types
interface ConversationApiResponse {
  conversationId: string;
  srcIp: string;
  srcPort: number | null;
  dstIp: string;
  dstPort: number | null;
  /** Who sent SYN without ACK (#496). Null when unknown — no handshake, or capture joined mid-flow. */
  initiatorIp?: string | null;
  srcMac?: string | null;
  dstMac?: string | null;
  initiatorPort?: number | null;
  protocol: string;
  appName?: string | null;
  /** The detection rule that named the protocol (#358); detail only. */
  appNamedBy?: string | null;
  /** nDPI's own name when a rule named the protocol (#358); detail only. */
  ndpiAppName?: string | null;
  tsharkProtocol?: string | null;
  vlanId?: number | null;
  fragmentedPackets?: number | null;
  category?: string | null;
  hostname?: string | null;
  ja3Client?: string | null;
  ja3Server?: string | null;
  ja4Client?: string | null;
  tlsVersion?: string | null;
  connectionOutcome?: string | null;
  tlsCertificate?: TlsCertificate | null;
  tlsIssuer?: string | null;
  tlsSubject?: string | null;
  tlsNotBefore?: string | number[] | null;
  tlsNotAfter?: string | number[] | null;
  flowRisks?: string[] | null;
  customSignatures?: string[] | null;
  suricataAlerts?: string[] | null;
  httpUserAgents?: string[] | null;
  detectedFileTypes?: string[] | null;
  srcGeo?: ConversationGeoInfo | null;
  dstGeo?: ConversationGeoInfo | null;
  srcAccount?: AccountAtTime | null;
  dstAccount?: AccountAtTime | null;
  packetCount: number;
  totalBytes: number;
  bytesSrcToDst?: number | null;
  bytesDstToSrc?: number | null;
  packetsSrcToDst?: number | null;
  packetsDstToSrc?: number | null;
  idsAlerts?: Array<Omit<IdsAlert, 'time'> & { time?: string | number[] | null }> | null;
  idsAlertCount?: number | null;
  anomalies?: Array<Omit<ProtocolAnomaly, 'time'> & { time?: string | number[] | null }> | null;
  startTime: string | number[];
  endTime: string | number[];
  durationMs: number;
}

interface PacketApiResponse {
  id: string;
  packetNumber: number;
  timestamp: string | number[];
  srcIp: string;
  srcPort: number | null;
  dstIp: string;
  dstPort: number | null;
  /** Who sent SYN without ACK (#496). Null when unknown — no handshake, or capture joined mid-flow. */
  initiatorIp?: string | null;
  initiatorPort?: number | null;
  protocol: string;
  packetSize: number;
  info: string | null;
  payload: string | null;
  detectedFileType?: string | null;
}

interface ConversationDetailApiResponse extends ConversationApiResponse {
  packets: PacketApiResponse[];
}

const L2_PROTOCOLS = new Set([
  'ARP',
  'STP',
  'RSTP',
  'LLDP',
  'CDP',
  'LOOP',
  'EAPOL',
  'LACP',
  'PVST',
]);
const L3_PROTOCOLS = new Set(['ICMP', 'ICMPV6', 'IGMP', 'OSPF', 'GRE', 'VRRP']);

function getProtocol(protocolName: string): Protocol {
  const name = protocolName.toUpperCase();
  const layer: Protocol['layer'] =
    name === 'TCP' || name === 'UDP'
      ? 'transport'
      : L3_PROTOCOLS.has(name)
        ? 'network'
        : L2_PROTOCOLS.has(name)
          ? 'link'
          : 'application';
  return { layer, name };
}

function transformConversation(
  apiData: ConversationApiResponse,
  packets: Packet[] = []
): Conversation {
  // Each side's MAC (#462): the machine, or for outside traffic the site's router.
  const srcEndpoint: NetworkEndpoint = {
    ip: apiData.srcIp,
    port: apiData.srcPort ?? 0,
    mac: apiData.srcMac ?? undefined,
  };
  const dstEndpoint: NetworkEndpoint = {
    ip: apiData.dstIp,
    port: apiData.dstPort ?? 0,
    mac: apiData.dstMac ?? undefined,
  };

  return {
    id: apiData.conversationId,
    endpoints: [srcEndpoint, dstEndpoint],
    initiatorIp: apiData.initiatorIp ?? undefined,
    initiatorPort: apiData.initiatorPort ?? undefined,
    protocol: getProtocol(apiData.protocol),
    appName: apiData.appName ?? undefined,
    appNamedBy: apiData.appNamedBy ?? undefined,
    ndpiAppName: apiData.ndpiAppName ?? undefined,
    tsharkProtocol: apiData.tsharkProtocol ?? undefined,
    vlanId: apiData.vlanId ?? undefined,
    fragmentedPackets: apiData.fragmentedPackets ?? undefined,
    category: apiData.category ?? undefined,
    hostname: apiData.hostname ?? undefined,
    ja3Client: apiData.ja3Client ?? undefined,
    ja3Server: apiData.ja3Server ?? undefined,
    ja4Client: apiData.ja4Client ?? undefined,
    tlsVersion: apiData.tlsVersion ?? undefined,
    connectionOutcome: apiData.connectionOutcome ?? null,
    tlsCertificate: apiData.tlsCertificate ?? null,
    tlsIssuer: apiData.tlsIssuer ?? undefined,
    tlsSubject: apiData.tlsSubject ?? undefined,
    tlsNotBefore: apiData.tlsNotBefore != null ? parseDateTime(apiData.tlsNotBefore) : undefined,
    tlsNotAfter: apiData.tlsNotAfter != null ? parseDateTime(apiData.tlsNotAfter) : undefined,
    flowRisks: apiData.flowRisks ?? [],
    customSignatures: apiData.customSignatures ?? [],
    suricataAlerts: apiData.suricataAlerts ?? [],
    httpUserAgents: apiData.httpUserAgents ?? [],
    detectedFileTypes: apiData.detectedFileTypes ?? [],
    srcGeo: apiData.srcGeo ?? undefined,
    dstGeo: apiData.dstGeo ?? undefined,
    srcAccount: apiData.srcAccount ?? undefined,
    dstAccount: apiData.dstAccount ?? undefined,
    startTime: parseDateTime(apiData.startTime),
    endTime: parseDateTime(apiData.endTime),
    packetCount: apiData.packetCount,
    totalBytes: apiData.totalBytes,
    bytesSrcToDst: apiData.bytesSrcToDst ?? null,
    idsAlertCount: apiData.idsAlertCount ?? null,
    bytesDstToSrc: apiData.bytesDstToSrc ?? null,
    packetsSrcToDst: apiData.packetsSrcToDst ?? null,
    packetsDstToSrc: apiData.packetsDstToSrc ?? null,
    anomalies: (apiData.anomalies ?? []).map(a => ({
      ...a,
      time: a.time != null ? parseDateTime(a.time) : undefined,
    })),
    idsAlerts: (apiData.idsAlerts ?? []).map(a => ({
      ...a,
      time: a.time != null ? parseDateTime(a.time) : undefined,
    })),
    packets,
    direction: (apiData.flowRisks ?? []).includes('unidirectional_traffic')
      ? 'unidirectional'
      : 'bidirectional',
  };
}

function transformPacket(apiData: PacketApiResponse, protocol: Protocol): Packet {
  return {
    id: apiData.id,
    packetNumber: apiData.packetNumber,
    timestamp: parseDateTime(apiData.timestamp),
    source: { ip: apiData.srcIp, port: apiData.srcPort ?? 0 },
    destination: { ip: apiData.dstIp, port: apiData.dstPort ?? 0 },
    protocol,
    size: apiData.packetSize,
    info: apiData.info ?? undefined,
    payload: apiData.payload ?? '',
    detectedFileType: apiData.detectedFileType ?? undefined,
    flags: [],
  };
}

// Session reconstruction types
export interface SessionChunk {
  direction: 'CLIENT' | 'SERVER';
  text: string;
  binary: boolean;
  byteLength: number;
}

export interface HttpMessage {
  firstLine: string;
  headers: Record<string, string>;
  body: string | null;
  bodyBinary: boolean;
  bodyDecompressed: boolean;
  bodyEncoding: string | null;
  bodyCompressedLength: number;
  bodyTruncated: boolean;
  bodyLength: number;
}

export interface HttpExchange {
  request: HttpMessage | null;
  response: HttpMessage | null;
}

export interface StunMessage {
  direction: 'CLIENT' | 'SERVER';
  messageType: string;
  messageClass: string;
  transactionId: string;
  attributes: Record<string, string>;
}

export interface MediaInfo {
  mediaType: 'VIDEO' | 'AUDIO' | 'IMAGE' | 'MEDIA';
  containerFormat: string;
  codec: string | null;
  width: number | null;
  height: number | null;
  sampleRate: number | null;
  streamCount: number | null;
}

export interface SessionData {
  detectedProtocol: string | null;
  chunks: SessionChunk[];
  httpExchanges: HttpExchange[] | null;
  stunMessages: StunMessage[] | null;
  mediaInfo: MediaInfo | null;
  truncated: boolean;
  totalClientBytes: number;
  totalServerBytes: number;
  errorMessage: string | null;
}

/** The most conversations the API returns in one page. */
const API_MAX_PAGE_SIZE = 10000;

export const conversationService = {
  /**
   * Every conversation matching `filters`, fetched a page at a time: the API caps a page at
   * 10,000, and a diagram that stopped at one page silently lost every edge past it. Pages are
   * ordered by id, so they never overlap or skip a row; after the first, they load in parallel.
   */
  getAllConversations: async (
    fileId: string,
    filters: Omit<ConversationFilters, 'page' | 'pageSize' | 'sortBy' | 'sortDir'>
  ): Promise<Conversation[]> => {
    const page = (n: number) =>
      conversationService.getConversations(fileId, {
        ...filters,
        sortBy: 'id',
        sortDir: 'asc',
        page: n,
        pageSize: API_MAX_PAGE_SIZE,
      });
    const first = await page(1);
    if (first.totalPages <= 1) return first.data;
    const rest = await Promise.all(
      Array.from({ length: first.totalPages - 1 }, (_, i) => page(i + 2))
    );
    return [...first.data, ...rest.flatMap(r => r.data)];
  },

  /**
   * Get conversations for a PCAP file with structured filtering, sorting, and pagination.
   */
  getConversations: async (
    fileId: string,
    filters: ConversationFilters
  ): Promise<PaginatedResponse<Conversation>> => {
    const params: Record<string, string> = {
      page: String(filters.page),
      pageSize: String(filters.pageSize),
    };
    if (filters.ip) params.ip = filters.ip;
    if (filters.srcIp) params.srcIp = filters.srcIp;
    if (filters.dstIp) params.dstIp = filters.dstIp;
    if (filters.networkId) params.networkId = filters.networkId;
    if (filters.port) params.port = filters.port;
    if (filters.payloadContains) params.payloadContains = filters.payloadContains;
    if (filters.protocols.length > 0) params.protocols = filters.protocols.join(',');
    if (filters.l7Protocols.length > 0) params.l7Protocols = filters.l7Protocols.join(',');
    if (filters.apps.length > 0) params.apps = filters.apps.join(',');
    if (filters.categories.length > 0) params.categories = filters.categories.join(',');
    if (filters.outcomes?.length) params.outcomes = filters.outcomes.join(',');
    if (filters.fragmented) params.fragmented = 'true';
    if (filters.hasRisks) params.hasRisks = 'true';
    if (filters.fileTypes.length > 0) params.fileTypes = filters.fileTypes.join(',');
    if (filters.riskTypes.length > 0) params.riskTypes = filters.riskTypes.join(',');
    if (filters.customSignatures.length > 0)
      params.customSignatures = filters.customSignatures.join(',');
    if (filters.suricataAlerts.length > 0) params.suricataAlerts = filters.suricataAlerts.join(',');
    if (filters.attack?.length) params.attack = filters.attack.join(',');
    if (filters.deviceTypes && filters.deviceTypes.length > 0)
      params.deviceTypes = filters.deviceTypes.join(',');
    if (filters.countries && filters.countries.length > 0)
      params.countries = filters.countries.join(',');
    if (filters.sortBy) params.sortBy = filters.sortBy;
    if (filters.sortBy) params.sortDir = filters.sortDir;

    const response = await apiClient.get<{
      data: ConversationApiResponse[];
      page: number;
      pageSize: number;
      total: number;
      totalPages: number;
    }>(API_ENDPOINTS.CONVERSATIONS(fileId), { params });

    return {
      data: response.data.data.map(c => transformConversation(c)),
      page: response.data.page,
      pageSize: response.data.pageSize,
      total: response.data.total,
      totalPages: response.data.totalPages,
    };
  },

  /**
   * Build a URL for the CSV export endpoint with the current filters.
   */
  getExportUrl: (fileId: string, filters: ConversationFilters): string => {
    const params = new URLSearchParams();
    if (filters.ip) params.set('ip', filters.ip);
    if (filters.srcIp) params.set('srcIp', filters.srcIp);
    if (filters.dstIp) params.set('dstIp', filters.dstIp);
    if (filters.port) params.set('port', filters.port);
    if (filters.payloadContains) params.set('payloadContains', filters.payloadContains);
    if (filters.protocols.length > 0) params.set('protocols', filters.protocols.join(','));
    if (filters.l7Protocols.length > 0) params.set('l7Protocols', filters.l7Protocols.join(','));
    if (filters.apps.length > 0) params.set('apps', filters.apps.join(','));
    if (filters.categories.length > 0) params.set('categories', filters.categories.join(','));
    if (filters.outcomes?.length) params.set('outcomes', filters.outcomes.join(','));
    if (filters.fragmented) params.set('fragmented', 'true');
    if (filters.hasRisks) params.set('hasRisks', 'true');
    if (filters.fileTypes.length > 0) params.set('fileTypes', filters.fileTypes.join(','));
    if (filters.riskTypes.length > 0) params.set('riskTypes', filters.riskTypes.join(','));
    if (filters.customSignatures.length > 0)
      params.set('customSignatures', filters.customSignatures.join(','));
    if (filters.suricataAlerts.length > 0)
      params.set('suricataAlerts', filters.suricataAlerts.join(','));
    if (filters.attack?.length) params.set('attack', filters.attack.join(','));
    if (filters.deviceTypes && filters.deviceTypes.length > 0)
      params.set('deviceTypes', filters.deviceTypes.join(','));
    if (filters.countries && filters.countries.length > 0)
      params.set('countries', filters.countries.join(','));
    if (filters.sortBy) params.set('sortBy', filters.sortBy);
    if (filters.sortBy) params.set('sortDir', filters.sortDir);
    params.set('timeZone', displayTimeZone());
    const qs = params.toString();
    return directApiUrl(`${API_ENDPOINTS.CONVERSATIONS_EXPORT(fileId)}${qs ? '?' + qs : ''}`);
  },

  /**
   * Build a URL to export a single conversation as a PCAP file.
   */
  getConversationPcapExportUrl: (conversationId: string): string => {
    return directApiUrl(API_ENDPOINTS.CONVERSATION_PCAP_EXPORT(conversationId));
  },

  /**
   * The current filters as the PCAP export's query string (no "?"), empty when nothing is
   * filtered. An anonymised export stores it to cut the capture the same way (#1485).
   */
  getFilterQuery: (filters: ConversationFilters): string => {
    const params = new URLSearchParams();
    if (filters.ip) params.set('ip', filters.ip);
    if (filters.srcIp) params.set('srcIp', filters.srcIp);
    if (filters.dstIp) params.set('dstIp', filters.dstIp);
    if (filters.port) params.set('port', filters.port);
    if (filters.payloadContains) params.set('payloadContains', filters.payloadContains);
    if (filters.protocols.length > 0) params.set('protocols', filters.protocols.join(','));
    if (filters.l7Protocols.length > 0) params.set('l7Protocols', filters.l7Protocols.join(','));
    if (filters.apps.length > 0) params.set('apps', filters.apps.join(','));
    if (filters.categories.length > 0) params.set('categories', filters.categories.join(','));
    if (filters.outcomes?.length) params.set('outcomes', filters.outcomes.join(','));
    if (filters.fragmented) params.set('fragmented', 'true');
    if (filters.hasRisks) params.set('hasRisks', 'true');
    if (filters.fileTypes.length > 0) params.set('fileTypes', filters.fileTypes.join(','));
    if (filters.riskTypes.length > 0) params.set('riskTypes', filters.riskTypes.join(','));
    if (filters.customSignatures.length > 0)
      params.set('customSignatures', filters.customSignatures.join(','));
    if (filters.suricataAlerts.length > 0)
      params.set('suricataAlerts', filters.suricataAlerts.join(','));
    if (filters.attack?.length) params.set('attack', filters.attack.join(','));
    if (filters.deviceTypes && filters.deviceTypes.length > 0)
      params.set('deviceTypes', filters.deviceTypes.join(','));
    if (filters.countries && filters.countries.length > 0)
      params.set('countries', filters.countries.join(','));
    if (filters.sortBy) params.set('sortBy', filters.sortBy);
    if (filters.sortBy) params.set('sortDir', filters.sortDir);
    return params.toString();
  },

  /**
   * Build a URL for the PCAP export endpoint with the current filters.
   */
  getPcapExportUrl: (fileId: string, filters: ConversationFilters): string => {
    const qs = conversationService.getFilterQuery(filters);
    return directApiUrl(`${API_ENDPOINTS.CONVERSATIONS_PCAP_EXPORT(fileId)}${qs ? '?' + qs : ''}`);
  },

  /**
   * Returns distinct custom signature rule names triggered for the given file.
   */
  getCustomSignatures: async (fileId: string, networkId?: string): Promise<string[]> => {
    // In a network, its own rules' matches too (#925 phase 3).
    const response = await apiClient.get<string[]>(
      `/conversations/${fileId}/custom-signatures`,
      networkId ? { params: { networkId } } : undefined
    );
    return response.data;
  },

  /**
   * Returns distinct Suricata IDS alert strings present in this file's conversations.
   */
  /** The ATT&CK tactics and techniques this capture's IDS alerts carry (#1480). */
  getAttackOptions: async (fileId: string): Promise<AttackOption[]> => {
    const response = await apiClient.get<AttackOption[]>(`/conversations/${fileId}/attack-options`);
    return response.data;
  },

  getSuricataAlerts: async (fileId: string): Promise<string[]> => {
    const response = await apiClient.get<string[]>(`/conversations/${fileId}/suricata-alerts`);
    return response.data;
  },

  /**
   * Returns the global detection rules' names and severities (#925), to colour matches by
   * severity. Disabled rules are included: their old matches still carry the name.
   */
  getSignatureRules: async (
    fileId?: string,
    networkId?: string
  ): Promise<{ name: string; severity: string; scope: string }[]> => {
    // With a capture, its own rules too; with a network, that network's (#925 phase 3), so their
    // matches get a colour and a scope label. A network rule's scope is "NETWORK:<name>".
    const params: Record<string, string> = {};
    if (fileId) params.fileId = fileId;
    if (fileId && networkId) params.networkId = networkId;
    const response = await apiClient.get<
      { name: string; severity: string; scope: string; networkName?: string | null }[]
    >(API_ENDPOINTS.DETECTION_RULES, { params });
    return response.data.map(r => ({
      name: r.name,
      severity: r.severity,
      scope: r.scope === 'NETWORK' ? `NETWORK:${r.networkName ?? 'network'}` : r.scope,
    }));
  },

  /** Conversations per filter value, for the counts on the filter chips. */
  getFacetCounts: async (fileId: string): Promise<ConversationFacetCounts> => {
    const response = await apiClient.get<ConversationFacetCounts>(
      `/conversations/${fileId}/facet-counts`
    );
    return response.data;
  },

  /**
   * Returns distinct country codes seen in external IPs for this file, as "CC|Country" strings.
   */
  getCountries: async (fileId: string): Promise<string[]> => {
    const response = await apiClient.get<string[]>(`/conversations/${fileId}/countries`);
    return response.data;
  },

  /**
   * Returns distinct nDPI risk type strings present in at-risk conversations for the given file.
   */
  getRiskTypes: async (fileId: string): Promise<string[]> => {
    const response = await apiClient.get<string[]>(API_ENDPOINTS.RISK_TYPES(fileId));
    return response.data;
  },

  /**
   * Returns distinct detected file types present in packets for the given file.
   */
  getFileTypes: async (fileId: string): Promise<string[]> => {
    const response = await apiClient.get<string[]>(`/conversations/${fileId}/file-types`);
    return response.data;
  },

  /**
   * Returns device-type classifications for all unique hosts in the given file.
   */
  /** Every Windows account seen on one host, oldest first: its login timeline (#812). */
  getWindowsLogons: async (fileId: string, ip: string): Promise<WindowsLogon[]> => {
    const response = await apiClient.get<WindowsLogon[]>(API_ENDPOINTS.WINDOWS_LOGONS(fileId, ip));
    return response.data;
  },

  /** What a device advertised over mDNS, SSDP and WS-Discovery (#1458, #343, #1460). */
  getServiceAnnouncements: async (fileId: string, ip: string): Promise<ServiceAnnouncement[]> => {
    const response = await apiClient.get<ServiceAnnouncement[]>(
      API_ENDPOINTS.SERVICE_ANNOUNCEMENTS(fileId, ip)
    );
    return response.data;
  },

  /** What a network device on one host announced about itself over LLDP/CDP (#1459). */
  getLinkAnnouncements: async (fileId: string, ip: string): Promise<LinkAnnouncement[]> => {
    const response = await apiClient.get<LinkAnnouncement[]>(
      API_ENDPOINTS.LINK_ANNOUNCEMENTS(fileId, ip)
    );
    return response.data;
  },

  getHostClassifications: async (fileId: string): Promise<HostClassification[]> => {
    const response = await apiClient.get<HostClassification[]>(
      API_ENDPOINTS.HOST_CLASSIFICATIONS(fileId)
    );
    return response.data;
  },

  /**
   * Adjudicated per-host identities for a file (winner-or-contested; #512 slice 5). Pass `ips` to
   * fetch only those hosts (#576), e.g. a conversation's two endpoints, instead of every host in the
   * file. Sent as one comma-separated param, because axios's default `ips[]=` form doesn't bind to
   * Spring's List<String>.
   */
  getHostIdentities: async (fileId: string, ips?: string[]): Promise<HostIdentity[]> => {
    const response = await apiClient.get<HostIdentity[]>(
      API_ENDPOINTS.HOST_IDENTITIES(fileId),
      ips && ips.length > 0 ? { params: { ips: ips.join(',') } } : undefined
    );
    return response.data;
  },

  /**
   * Full explainable classification (verdict + evidence axes) for one host, keyed by fileId+ip —
   * lets any surface render the graph's "verdict, and why" panel without the graph's node data.
   */
  getHostIdentityEvidence: async (fileId: string, ip: string): Promise<HostIdentityEvidence> => {
    const response = await apiClient.get<HostIdentityEvidence>(
      API_ENDPOINTS.HOST_IDENTITY_EVIDENCE(fileId, ip)
    );
    return response.data;
  },

  /**
   * Reconstruct the full TCP/UDP session for a conversation and decode the application payload.
   */
  reconstructSession: async (conversationId: string): Promise<SessionData> => {
    const response = await apiClient.get<SessionData>(
      `/conversations/detail/${conversationId}/session`
    );
    return response.data;
  },

  /**
   * Get detailed conversation info including the full packet stream.
   */
  getConversationDetail: async (
    conversationId: string,
    networkId?: string
  ): Promise<Conversation> => {
    const response = await apiClient.get<ConversationDetailApiResponse>(
      API_ENDPOINTS.CONVERSATION_DETAIL(conversationId),
      networkId ? { params: { networkId } } : undefined
    );

    const apiData = response.data;
    const protocol = getProtocol(apiData.protocol);
    const packets = (apiData.packets ?? []).map(p => transformPacket(p, protocol));
    return transformConversation(apiData, packets);
  },
};
