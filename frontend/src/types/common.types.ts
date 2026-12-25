// Packet and Network Types
export interface Packet {
  id: string;
  /** Frame number within the capture (matches tshark frame.number); used for deep-link highlighting. */
  packetNumber?: number;
  timestamp: number;
  source: NetworkEndpoint;
  destination: NetworkEndpoint;
  protocol: Protocol;
  size: number;
  info?: string;
  payload: string;
  detectedFileType?: string;
  flags?: string[];
}

export interface NetworkEndpoint {
  ip: string;
  port: number;
  mac?: string;
  hostname?: string;
}

export interface Protocol {
  layer: 'link' | 'network' | 'transport' | 'application';
  name: string;
  version?: string;
}

export interface DetectedApplication {
  name: string;
  packetCount: number;
  bytes: number;
}

export interface CategoryStat {
  category: string;
  count: number;
  percentage: number;
  bytes: number;
}

export interface ConversationGeoInfo {
  country: string;
  countryCode: string;
  asn?: string;
  org?: string;
  /** What kind of org owns the address (#295); absent when its name doesn't say. */
  orgKind?: string;
  geoSource?: string;
}

// Conversation Types
export interface Conversation {
  id: string;
  endpoints: [NetworkEndpoint, NetworkEndpoint];
  /**
   * The endpoint that opened the connection — sent SYN without ACK (#496). MEASURED.
   *
   * <p>Not `endpoints[0]`: A→B and B→A are normalised into one conversation, so the first endpoint
   * is whichever sorted first, not who started it.
   *
   * Undefined means **unknown**, never "nobody initiated" — UDP/ICMP/ARP have no handshake, and a
   * capture can join mid-flow. Do not fill the gap by guessing from port numbers: that was #496.
   */
  initiatorIp?: string;
  initiatorPort?: number;
  protocol: Protocol;
  appName?: string;
  /** The detection rule that named the protocol `appName` (#358); undefined when it's nDPI's. */
  appNamedBy?: string;
  /** nDPI's own application name, when a rule named the protocol instead (#358). */
  ndpiAppName?: string;
  tsharkProtocol?: string;
  /** 802.1Q VLAN its frames were tagged with (#464); undefined when untagged, as is usual. */
  vlanId?: number;
  /** IP fragments its packets arrived in (#345); undefined when none. */
  fragmentedPackets?: number;
  category?: string;
  hostname?: string;
  ja3Client?: string;
  ja3Server?: string;
  /** JA4 client fingerprint, from nDPI (#599). */
  ja4Client?: string;
  /** Negotiated TLS version, e.g. "TLS 1.2", from Suricata (#599). */
  tlsVersion?: string;
  /** The server certificate's detail and checks (#1235); absent when the certificate wasn't seen. */
  tlsCertificate?: TlsCertificate | null;
  /** How the TCP connection went (#1233): ANSWERED, NO_ANSWER, REJECTED; absent when unknown. */
  connectionOutcome?: string | null;
  tlsIssuer?: string;
  tlsSubject?: string;
  tlsNotBefore?: number;
  tlsNotAfter?: number;
  flowRisks: string[];
  customSignatures: string[];
  suricataAlerts: string[];
  httpUserAgents: string[];
  detectedFileTypes: string[];
  startTime: number;
  endTime: number;
  packetCount: number;
  totalBytes: number;
  /** Bytes from srcIp to dstIp and back (#1260); absent for conversations analysed before then. */
  bytesSrcToDst?: number | null;
  bytesDstToSrc?: number | null;
  /** Packets each way (#427); absent for conversations analysed before then. */
  packetsSrcToDst?: number | null;
  packetsDstToSrc?: number | null;
  /** Each Suricata alert as it fired (#1265), oldest first; absent for captures analysed before. */
  idsAlerts?: IdsAlert[];
  /**
   * How many alerts fired (#1284). More than idsAlerts holds when the records stopped at their cap
   * (100 each way on a connection, 20,000 per capture): those are the first. Absent for older captures.
   */
  idsAlertCount?: number | null;
  /** Suricata's protocol anomalies (#1268), oldest first; absent for captures analysed before. */
  anomalies?: ProtocolAnomaly[];
  packets: Packet[];
  direction: 'bidirectional' | 'unidirectional';
  srcGeo?: ConversationGeoInfo;
  dstGeo?: ConversationGeoInfo;
  /** Who was logged in on each endpoint when this started (#812). */
  srcAccount?: AccountAtTime;
  dstAccount?: AccountAtTime;
}

/**
 * Who was logged in on a conversation endpoint when it started (#812 follow-up). Only answered
 * when unambiguous: with several accounts, `username` is null and `accountCount` says how many.
 */
export interface AccountAtTime {
  username?: string | null;
  accountCount: number;
  /** When that account was first seen logging in. */
  firstLoginAt?: string | number[] | null;
}


// Analysis Types
export interface AnalysisSummary {
  fileId: string;
  fileName: string;
  fileSize: number;
  uploadTime: number;
  totalPackets: number;
  totalConversations: number;
  timeRange: [number, number];
  protocolDistribution: ProtocolStats[];
  topConversations: Conversation[];
  uniqueHosts: NetworkEndpoint[];
  detectedApplications?: DetectedApplication[];
  detectedApplicationsTruncated?: boolean;
  detectedL7Protocols?: string[];
  categoryDistribution?: CategoryStat[];
  fiveWs?: FiveWsAnalysis;
  securityAlertCount?: number;
  triggeredCustomRules?: string[];
}

// Alias for backward compatibility
export type AnalysisData = AnalysisSummary;

export interface ProtocolStats {
  protocol: string;
  count: number;
  percentage: number;
  bytes: number;
}

// Five W's Analysis
export interface FiveWsAnalysis {
  who: WhoAnalysis;
  what: WhatAnalysis;
  when: WhenAnalysis;
  where: WhereAnalysis;
  why: WhyAnalysis;
}

export interface WhoAnalysis {
  hosts: HostInfo[];
  topTalkers: NetworkEndpoint[];
  roles: { [ip: string]: 'client' | 'server' | 'both' };
}

export interface HostInfo {
  endpoint: NetworkEndpoint;
  packetsSent: number;
  packetsReceived: number;
  bytesSent: number;
  bytesReceived: number;
  role: 'client' | 'server' | 'both';
}

export interface WhatAnalysis {
  protocols: ProtocolStats[];
  services: ServiceInfo[];
  dataTransferred: number;
}

export interface ServiceInfo {
  name: string;
  port: number;
  protocol: string;
  packetCount: number;
  bytes: number;
}

export interface WhenAnalysis {
  startTime: number;
  endTime: number;
  duration: number;
  peakActivity: TimeWindow[];
}

export interface TimeWindow {
  start: number;
  end: number;
  packetCount: number;
  bytes: number;
}

export interface WhereAnalysis {
  internalNetworks: string[];
  externalNetworks: string[];
  geolocation: { [ip: string]: GeoInfo };
}

export interface GeoInfo {
  country?: string;
  city?: string;
  latitude?: number;
  longitude?: number;
}

export interface WhyAnalysis {
  purposes: string[];
  anomalies: Anomaly[];
  suspiciousActivity: SuspiciousActivity[];
}

export interface Anomaly {
  id: string;
  type: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  description: string;
  timestamp: number;
  relatedPackets: string[];
  recommendations?: string[];
}

export interface SuspiciousActivity {
  id: string;
  type: string;
  description: string;
  timestamp: number;
  source: NetworkEndpoint;
  destination?: NetworkEndpoint;
  confidence: number;
}

// Kill Chain Types
export interface KillChainPhase {
  phase:
    | 'reconnaissance'
    | 'weaponization'
    | 'delivery'
    | 'exploitation'
    | 'installation'
    | 'command-control'
    | 'actions';
  indicators: string[];
  confidence: number;
  relatedPackets: string[];
  timestamp: number;
}

// Story Aggregate Types
export interface StoryAggregates {
  coverage: StoryCoverage;
  topExternalAsns: AsnEntry[];
  protocolRiskMatrix: ProtocolRiskEntry[];
  tlsAnomalySummary: TlsAnomalySummary;
  unknownAppPct: number;
  beaconCandidates: BeaconCandidate[];
}

export interface StoryCoverage {
  totalConversations: number;
  shownConversations: number;
  totalPackets: number;
  shownPackets: number;
  bytesCoveragePct: number;
}

export interface AsnEntry {
  asn: string | null;
  org: string;
  /** What kind of org (#295): VPN, CDN, HOSTING, ISP, EDUCATION, GOVERNMENT; absent if unknown. */
  orgKind?: string | null;
  country: string | null;
  bytes: number;
  pct: number;
  flowCount: number;
}

export interface ProtocolRiskEntry {
  protocol: string;
  total: number;
  atRisk: number;
}

export interface TlsAnomalySummary {
  selfSigned: number;
  expired: number;
  unknownCa: number;
  total: number;
}

export interface BeaconCandidate {
  srcIp: string;
  dstIp: string | null;
  dstPort: number | null;
  protocol: string;
  appName: string | null;
  flowCount: number;
  avgIntervalMs: number;
  cv: number;
}

export type FindingType =
  | 'NDPI_RISK'
  | 'BEACON'
  | 'TLS_ANOMALY'
  | 'VOLUME'
  | 'FAN_OUT'
  | 'LONG_SESSION'
  | 'UNKNOWN_APP'
  | 'PORT_PROTOCOL_MISMATCH'
  | 'COVERAGE_GAP'
  /** Conversations matched by a detection rule (#925). */
  | 'DETECTION_RULE';

export type FindingSeverity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';

export interface Finding {
  type: FindingType;
  severity: FindingSeverity;
  title: string;
  summary: string;
  metrics: Record<string, number | string | null>;
  affectedIps: string[];
}

export interface InvestigationQuery {
  id: string;
  label: string;
  srcIp?: string | null;
  dstIp?: string | null;
  dstPort?: number | null;
  protocol?: string | null;
  appName?: string | null;
  category?: string | null;
  hasRisks?: boolean | null;
  hasTlsAnomaly?: boolean | null;
  riskType?: string | null;
  minBytes?: number | null;
  maxBytes?: number | null;
  minFlows?: number | null;
}

export interface Hypothesis {
  id: string;
  queryRef: string;
  hypothesis: string;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
}

export interface ConversationEvidence {
  srcIp: string;
  srcPort?: number;
  dstIp: string;
  dstPort?: number;
  protocol: string;
  appName?: string | null;
  category?: string | null;
  hostname?: string | null;
  totalBytes?: number | null;
  packetCount?: number | null;
  startTime?: string | null;
  endTime?: string | null;
  flowRisks?: string[];
  suricataAlerts?: string[];
  tlsIssuer?: string | null;
  tlsSubject?: string | null;
  ja3Client?: string | null;
}

export interface InvestigationStep {
  query: InvestigationQuery;
  hypothesis?: Hypothesis | null;
  conversations: ConversationEvidence[];
  conversationCount: number;
}

// Story Types
/** What the story's investigating agent concluded about one hypothesis (#622). */
export interface AgentHypothesis {
  hypothesis: string;
  status: 'SUPPORTED' | 'REFUTED' | 'OPEN';
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  evidence: string | null;
}

export interface Story {
  id: string;
  fileId: string;
  generatedAt: number;
  /** The verdict in one sentence, the page's headline; absent on older stories. */
  headline?: string | null;
  narrative: NarrativeSection[];
  highlights: Highlight[];
  timeline: StoryTimelineEvent[];
  suggestedQuestions?: string[];
  aggregates?: StoryAggregates;
  findings?: Finding[];
  investigationSteps?: InvestigationStep[];
  /** The agent's tool steps (#622); absent on stories from the fixed two-phase chain. */
  agentSteps?: import('@/features/chat/chatService').ChatStep[] | null;
  agentHypotheses?: AgentHypothesis[] | null;
  agentStopped?: string | null;
  /** The network whose detection rules the story used (#925); absent for the shared rules only. */
  networkId?: string | null;
  networkName?: string | null;
}

export interface NarrativeSection {
  title: string;
  content: string;
  type: 'summary' | 'detail' | 'anomaly' | 'conclusion';
  /** The section's point in one sentence; absent on stories written before the briefing layout. */
  lede?: string | null;
  /** Up to three numbers the section rests on, each a short label. */
  keyFacts?: string[] | null;
  /** How serious what it describes is, when the model said. */
  severity?: 'normal' | 'suspicious' | 'critical' | null;
  /** The ATT&CK ids it describes, only ones the capture's tags gave the writer (#1479); absent on older stories. */
  attack?: string[] | null;
  relatedData: {
    packets?: string[];
    conversations?: string[];
    hosts?: string[];
  };
}

export interface Highlight {
  id: string;
  type: 'anomaly' | 'insight' | 'warning' | 'info';
  title: string;
  description: string;
  timestamp?: number;
}

export interface StoryTimelineEvent {
  /** Capture time in ms; null when the model gave no time for it. */
  timestamp: number | null;
  title: string;
  description: string;
  type: 'normal' | 'suspicious' | 'critical';
  relatedData: {
    packets?: string[];
    conversations?: string[];
  };
}

// Timeline Types
export interface TimelineDataPoint {
  timestamp: number;
  packetCount: number;
  bytes: number;
  protocols: { [protocol: string]: number };
}

// Session Types
export interface Session {
  id: string;
  conversations: Conversation[];
  startTime: number;
  endTime: number;
  totalPackets: number;
  totalBytes: number;
  purpose?: string;
}

// Device Classification Types
export type DeviceType =
  | 'ROUTER'
  | 'MOBILE'
  | 'LAPTOP_DESKTOP'
  | 'SERVER'
  | 'IOT'
  | 'DNS_SERVER'
  | 'WEB_SERVER'
  | 'API_SERVER'
  | 'VIRTUAL_ADDRESS'
  | 'UNKNOWN'
  | string; // custom values from detection-rule classification hints (#926)

/** One Suricata protocol anomaly (#1268): malformed or one-sided traffic, not an attack signature. */
export interface ProtocolAnomaly {
  /** Epoch ms. */
  time?: number;
  srcIp?: string;
  type?: string;
  layer?: string;
  appProto?: string;
  event: string;
}

/** One Suricata alert as logged (#1265). `srcIp` sent the packet that fired it. */
export interface IdsAlert {
  /** Epoch ms. */
  time?: number;
  srcIp?: string;
  dstIp?: string;
  sid: number;
  signature: string;
  category?: string;
  severity?: number;
  /** The rule's own rating: Critical, Major, Minor, Informational. */
  signatureSeverity?: string;
  /** The rule's own confidence: High, Medium, Low. */
  confidence?: string;
  httpMethod?: string;
  httpHost?: string;
  httpUrl?: string;
  httpStatus?: number;
  /** Its ATT&CK tags (#1477): the rule's own, else its class's tactic. Empty when the rule says nothing. */
  attack?: AttackTag[];
}

/**
 * One MITRE ATT&CK tag (#1477) and who put it on: RULE (the IDS rule's own metadata), CHECK (one of
 * TracePcap's checks) or RULE_CLASS (the rule's class, which gives a tactic and never a technique).
 */
export interface AttackTag {
  tacticId: string;
  tacticName: string;
  /** Null for a tactic-only tag. */
  techniqueId: string | null;
  techniqueName: string | null;
  source: 'RULE' | 'CHECK' | 'RULE_CLASS' | 'ANALYST' | 'DETECTION_RULE';
  /** What it was tagged from: the check, the rule's class, or "rule metadata". */
  basis: string | null;
}

export interface HostClassification {
  ip: string;
  mac?: string;
  manufacturer?: string;
  /** Passively-discovered hostname for the host (DHCP/mDNS/NBNS/reverse DNS). */
  hostname?: string;
  /** How `hostname` was discovered: dhcp | mdns | lldp | cdp | llmnr | nbns | ntlm | reverse_dns | tls_cert | sni | manual. */
  hostnameSource?: HostnameSource;
  /** Windows sign-in username observed from this host (Kerberos AS-REQ / LDAP); person-level (#809). */
  loggedInUser?: string;
  /** How `loggedInUser` was discovered: kerberos_as_req or ntlm_auth (signed in) | ldap_dn (weaker). */
  loggedInUserSource?: string;
  /** The person behind `loggedInUser` ("Gabriel McDowell"), from a SAMR reply or an LDAP person DN. */
  loggedInUserRealName?: string;
  /**
   * How many distinct accounts were seen signing in (#812). `loggedInUser` is only set when this is
   * 1. With more, show "N accounts" and the host's login timeline rather than picking one.
   */
  loggedInUserCount?: number;
  ttl?: number;
  /** Every TTL seen from this IP, lowest first (#918). */
  ttls?: number[] | null;
  /** VIRTUAL_FAILOVER for a router failover pair's virtual address (#918). */
  addressKind?: string | null;
  /** Why this may be more than one machine (#918); absent when nothing conflicts. */
  identityWarning?: string | null;
  deviceType: DeviceType;
  confidence: number;
  /** Service roles this host was detected serving (e.g. ["dns"]); drives node-modal tabs. */
  serviceRoles?: string[];
}

/** Adjudicated identity of one host (#512 slice 5) — one answer, or an explicit contest. */
export interface HostIdentity {
  ip: string;
  /** The one answer to "what is this host?" — a device type, or the analyst's label verbatim. */
  primaryLabel: string;
  /** HUMAN (confirmed node-role label) or MACHINE (classification vote). */
  basis: 'HUMAN' | 'MACHINE';
  confidence: number;
  /** True when machine candidates were too close to call; render the contest, not the winner. */
  contested: boolean;
  /** Competing candidates when contested; each carries the reasons that voted for it. */
  candidates?: { label: string; source: string; score: number; reasons?: string[] }[] | null;
}

/** A passive OS guess from a host's TCP handshakes (#1487). */
export interface OsGuess {
  ip: string;
  /** REQUEST: from its SYNs, as a client. RESPONSE: its SYN-ACKs, as a server. */
  side: 'REQUEST' | 'RESPONSE';
  name: string;
  flavor: string | null;
  /** win, unix, other, or ! for a tool (Nmap's SYN scan). */
  osClass: string | null;
  generic: boolean;
  /** tracepcap (current systems) or p0f (older). */
  source: string;
  confidence: number;
  fuzzy: boolean;
  signature: string | null;
  matched: string | null;
  packets: number;
}

/**
 * The full explainable classification for one host (#556 follow-up): the adjudicated verdict plus
 * the measured evidence axes, fetchable from just fileId+ip so every host-inspection surface renders
 * the same "verdict, and why" experience.
 */
export interface HostIdentityEvidence {
  ip: string;
  // Verdict
  primaryLabel: string;
  basis: 'HUMAN' | 'MACHINE';
  confidence: number;
  contested: boolean;
  candidates?: { label: string; source: string; score: number; reasons?: string[] }[] | null;
  // Hardware facts
  manufacturer?: string | null;
  ttl?: number | null;
  /** Every TTL seen from this IP, lowest first (#918). */
  ttls?: number[] | null;
  /** Passive OS guesses from its TCP SYNs / SYN-ACKs (#1487), the most confident first. */
  osGuesses?: OsGuess[] | null;
  /** VIRTUAL_FAILOVER for a router failover pair's virtual address (#918). */
  addressKind?: string | null;
  /** Why this may be more than one machine (#918); absent when nothing conflicts. */
  identityWarning?: string | null;
  /** The last time Re-apply re-scored rule votes and changed the device type (#925). */
  reclassified?: { at: string; from: string; by: string; rules: string } | null;
  // Service facts
  serviceRoles: string[];
  ndpiApps: string[];
  // Behaviour facts (#496)
  initiatedConversations: number;
  answeredConversations: number;
  /** Direction-independent fan-out: total conversations / distinct peers, no measured-initiator gate.
   *  The router signal's raw input, shown when initiated/answered are both 0. */
  conversationCount: number;
  peerCount: number;
  // Geolocation (external hosts only; all null for private/internal IPs).
  country?: string | null;
  countryCode?: string | null;
  asn?: string | null;
  org?: string | null;
  /** What kind of org owns the address (#295); null when its name doesn't say. */
  orgKind?: string | null;
  geoSource?: string | null;
}

/** How a host's name was discovered from passive traffic. */
export type HostnameSource =
  | 'reverse_dns' | 'mdns' | 'lldp' | 'cdp' | 'llmnr' | 'nbns' | 'ntlm' | 'dhcp' | 'manual' | 'tls_cert' | 'sni';

// Filter Generator Types
export interface FilterGenerationRequest {
  fileId: string;
  naturalLanguageQuery: string;
}

export interface FilterGenerationResponse {
  filter: string;
  explanation: string;
  confidence: number;
  suggestions?: string[];
}

export interface FilterExecutionRequest {
  fileId: string;
  filter: string;
}

export interface FilterExecutionResponse {
  packets: Packet[];
  totalMatches: number;
  executionTime: number;
  page?: number;
  pageSize?: number;
  totalPages?: number;
}

/** A reference to an entity on the knowledge board (#813). */
export interface AnswerEntityRef {
  type: string;
  key: string;
}

/**
 * A deterministic answer to a standard investigation question (#813) — e.g. victim, C2, malware.
 * Distinct from the LLM narrative: these are conclusions deterministic checks drew from the
 * knowledge board, each with the grade it inherits and the basis behind it.
 */
export interface Answer {
  question: string;
  headline: string;
  grade: 'MEASURED' | 'REPORTED' | 'INFERRED' | string;
  subjects: AnswerEntityRef[];
  basis: string[];
  attributes: Record<string, unknown>;
  /** How the answer was reached, step by step (#1293). Older servers send none. */
  derivation?: DerivationStep[];
}

/**
 * One step in how an answer was reached (#1293): what was found, the rule that took it to the next
 * claim (null for context), how directly it's known, and the conversations it rests on.
 */
export interface DerivationStep {
  found: string;
  rule: string | null;
  grade: 'MEASURED' | 'REPORTED' | 'INFERRED' | string;
  conversations: string[];
}

/** One standing goal's outcome in the autonomous investigation (#819). */
export interface GoalOutcome {
  goal: 'VICTIM' | 'USER' | 'MALWARE' | 'C2' | string;
  answered: boolean;
  headline: string | null;
  grade: 'MEASURED' | 'REPORTED' | 'INFERRED' | string | null;
  confidence: number;
  basis: string[];
  subjects: AnswerEntityRef[];
  /** The answer's structured detail (a C2's address, how it was concluded); absent from older backends. */
  attributes?: Record<string, unknown>;
  /** How the answer was reached (#1293); absent from older backends. */
  derivation?: DerivationStep[];
}

/**
 * The autonomous investigation report (#819) — the goal-driven view over the knowledge board,
 * including what the pivots derived (a beacon classified as a C2, say) that the raw /answers do not
 * carry. Names the goals still open as first-class unknowns, and the techniques that contributed.
 */
export interface InvestigationReport {
  goals: GoalOutcome[];
  /** Answers that aren't a standing goal (e.g. a bulk data transfer to review). */
  additional: Answer[];
  unknowns: string[];
  coverage: string[];
  /** Candidates the checks tested and ruled out, with why (#1294); absent from older backends. */
  considered?: Considered[];
  /** Every investigation-framework category's status on this capture; absent from older backends. */
  categories?: CategoryStatus[];
  /** Where the capture was taken, how complete it is, the time it spans; absent from older backends. */
  context?: CaptureContext | null;
  /** Hosts read against the honeypot signatures; absent from older backends. */
  honeypots?: Honeypots | null;
  /** Each host's part in an attack, by ATT&CK tactic, in time order (#1478); absent from older backends. */
  attackFlow?: import('@/features/attack/types').AttackFlow | null;
}

/** One thing that points at a honeypot: a signature matched, a behaviour, or analyst evidence. */
export interface HoneypotSignal {
  source: 'signature' | 'behaviour' | 'analyst';
  /** The signature's id, or the behaviour's name (fan-in, many-services, os-mismatch). */
  id: string;
  /** The honeypot a signature names; null for behaviour. */
  honeypot: string | null;
  /** STRONG, MEDIUM or WEAK; null for analyst evidence. */
  strength: string | null;
  points: number;
  text: string;
}

/**
 * One host's honeypot role: inferred from two or more signals, and overridable. Overrides and
 * evidence go to the adjudication endpoints for the report's `question` and the host's address.
 */
export interface HoneypotHost {
  host: string;
  /** "Honeypot", "Not a honeypot", an analyst's own, or null: its signals don't settle it. */
  label: string | null;
  /** Which honeypot the signatures name, e.g. "Dionaea". */
  honeypot: string | null;
  /** "198.51.100.45 is a Dionaea honeypot"; null when undetermined. */
  described: string | null;
  basis: 'MACHINE' | 'HUMAN';
  confidence: number;
  contested: boolean;
  candidates: VantageCandidate[];
  signals: HoneypotSignal[];
  /** Why: the signals, the override's rationale, or why they fall short. */
  reason: string | null;
  overriddenBy: string | null;
}

export interface Honeypots {
  /** Every host with a signal, analyst evidence or an override; honeypots first. */
  hosts: HoneypotHost[];
  /** Hosts with one signature match and nothing else (a stock banner real servers send too), counted. */
  singleSignal: number;
  /** Servers whose banners and certificates were read against the signatures. */
  serversChecked: number;
  signaturesVersion: string | null;
  question: string;
  options: string[];
}

/** One vantage point the vote considered, and why. */
export interface VantageCandidate {
  label: string;
  score: number;
  reasons: string[];
}

/**
 * Where a capture was taken: inferred from its address mix, and overridable. Overrides and analyst
 * evidence go to the generic adjudication endpoints for `question` / `entityKey`.
 */
export interface VantagePoint {
  /** lan, uplink, client, server, sensor, "other" (an analyst's own label), or null: undetermined. */
  key: string | null;
  label: string | null;
  /** The one host the capture is centred on, when it is. */
  host: string | null;
  basis: 'MACHINE' | 'HUMAN';
  confidence: number;
  contested: boolean;
  candidates: VantageCandidate[];
  /** Why: the inference, the override's rationale, or why it can't tell. */
  reason: string | null;
  overriddenBy: string | null;
  question: string;
  entityKey: string;
  /** The labels an analyst can pick from. */
  options: string[];
}

export interface CaptureContext {
  vantage: VantagePoint;
  completeness: {
    label: string;
    /** complete, partial (traffic missing or uninspected) or notes. */
    level: 'complete' | 'partial' | 'notes';
    notes: { kind: string; level: string; text: string }[];
  };
  timeSpan: { start: string | null; end: string | null; durationMs: number | null; label: string | null };
}

/** A protocol in this capture worth a look for a category: what it shows, and its conversations. */
export interface CategoryLead {
  label: string;
  shows: string;
  /** Conversations URL query, e.g. "l7Protocols=KERBEROS". */
  query: string;
}

/**
 * One investigation-framework category on one capture (docs/architecture/investigation-framework.rst).
 * NOT_OBSERVABLE: the capture can't show it, and `reason` says why. `unchecked`: no check covers it
 * yet, so it is OPEN when the capture could show it.
 */
export interface CategoryStatus {
  key: string;
  axis: 'CONTEXT' | 'ENTITY' | 'ACTIVITY';
  label: string;
  /** The ATT&CK tactic id for an activity ("TA0011"). */
  attackId: string | null;
  status: 'ANSWERED' | 'RULED_OUT' | 'OPEN' | 'NOT_OBSERVABLE';
  unchecked: boolean;
  reason: string | null;
  leads: CategoryLead[];
  /** The ATT&CK techniques the capture shows for this tactic (#1477); empty off the activity axis. */
  techniques?: TechniqueEvidence[];
  /** Tags an analyst dismissed on this capture, with why and who (#1481). */
  dismissed?: { tacticId: string; techniqueId: string | null; reason: string | null; actor: string | null }[];
}

/** One technique (or tactic-only tag) on a capture, and how much evidence stands behind it. */
export interface TechniqueEvidence {
  tacticId: string;
  techniqueId: string | null;
  techniqueName: string | null;
  source: AttackTag['source'];
  basis: string | null;
  /** The answers or alerts behind it. */
  count: number;
  evidence: string;
  /** For alert tags, the rules that fired, most first. */
  signatures: string[];
}

/** A candidate a check tested and ruled out (#1294): what it was, the rule, and why it fell short. */
export interface Considered {
  question: string;
  candidate: string;
  rule: string | null;
  reason: string;
  conversations: string[];
}

/** Mirrors TlsCertificateDto (#1235): the checks are worked out by the backend. */
export interface TlsCertificate {
  sans: string[];
  keyType?: string | null;
  keyBits?: number | null;
  signatureAlgorithm?: string | null;
  selfSigned: boolean;
  chainLength: number;
  weakKey: boolean;
  weakSignature: boolean;
  /** Null when there's no server name to check or no SANs. */
  coversServerName?: boolean | null;
}
