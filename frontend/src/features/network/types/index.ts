// Network Graph Types
import type { DeviceType } from '@/types';

export type NodeType =
  | 'dns-server'
  | 'web-server'
  | 'ssh-server'
  | 'ftp-server'
  | 'mail-server'
  | 'dhcp-server'
  | 'ntp-server'
  | 'database-server'
  | 'router'
  | 'client'
  | 'l2-device'
  | 'unknown';

export interface NodeTypeEvidence {
  /** nDPI appName values seen in this host's traffic — evidence for the Service axis when no
   *  service role was detected, and a scoring signal for the Hardware axis on the backend. */
  ndpiApps?: string[];
}

export interface GraphNode {
  id: string;
  label: string;
  data: NodeData;
}

export interface NodeData {
  ip: string;
  mac?: string;
  /** True when this node is identified by a MAC address (pure L2 device with no IP). */
  isL2?: boolean;
  hostname?: string;
  /** How `hostname` was discovered: dhcp | mdns | lldp | cdp | llmnr | nbns | ntlm | reverse_dns | tls_cert | sni | manual. */
  hostnameSource?: string;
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
  packetsSent: number;
  packetsReceived: number;
  bytesSent: number;
  bytesReceived: number;
  totalBytes: number;
  role: 'client' | 'server' | 'both' | 'unknown';
  /** Measured behaviour facts behind `role` (#496): conversations this host opened / answered.
   *  Counted over the FULL conversation set (same pass that derives `role`), only where the
   *  backend recorded who initiated — flows with no measured initiator count toward neither. */
  initiatedConversations?: number;
  answeredConversations?: number;
  /** Direction-independent fan-out (#496): total conversations and distinct peers, counted WITHOUT
   *  the measured-initiator gate. These are the router signal's raw input, so the Behaviour axis can
   *  still show real evidence on a capture where flow direction was never measured (initiated/
   *  answered both 0). */
  conversationCount?: number;
  peerCount?: number;
  protocols: string[];
  connections: number;
  nodeType: NodeType;
  nodeTypeEvidence: NodeTypeEvidence;
  /** Device type from backend classification (e.g. ROUTER, MOBILE, SERVER, DNS_SERVER). */
  deviceType?: DeviceType;
  /** Service roles this host was detected serving (e.g. ["dns"]); drives node-modal tabs. */
  serviceRoles?: string[];
  /** Confidence score 0–100 from the classifier. */
  deviceConfidence?: number;
  /** Analyst-assigned role label (confirmed node role, e.g. "Finance DB") — display-only. */
  roleLabel?: string;
  /** Adjudicated identity (#512 slice 5b) — the display authority where present. */
  identityLabel?: string;
  identityBasis?: 'HUMAN' | 'MACHINE';
  identityConfidence?: number;
  /** True when machine candidates were too close to call; render the contest, not the winner. */
  identityContested?: boolean;
  identityCandidates?: { label: string; source: string; score: number; reasons?: string[] }[];
  /** Manufacturer from OUI lookup. */
  manufacturer?: string;
  /** TTL observed for this host. */
  ttl?: number;
  /** Which file(s) this node appears in — set only in compare mode. */
  sources?: string[];
  /**
   * Ghost/phantom node flags — set when a node shows signs of being an
   * unreachable or scan-artefact host. Possible values:
   *   'no-response'      — only ever appeared as dst in unidirectional conversations
   *   'arp-no-reply'     — subset of no-response, only ARP protocol
   *   'icmp-unreachable' — subset of no-response, only ICMP protocol
   *   'ttl-exceeded'     — only appeared as src of unidirectional ICMP (traceroute hop)
   */
  ghostFlags?: string[];
  /** Other addresses this device used in the capture (#same MAC): where it moved to or from. */
  moves?: { ip: string; direction: 'to' | 'from'; at: number; hostname?: string; evidence: string }[];
  /**
   * Set on a node standing for a device drawn once (#648, "One node per device"): the other
   * addresses it used in the capture, and the nodes it stands in for.
   */
  deviceAddresses?: string[];
  deviceMemberIds?: string[];
  /**
   * Set when this node is one of several devices that held the same address (#918 slice 2): the
   * node stands for that device's stretch only, and `ip` is the shared address. `of` is how many
   * devices held it.
   */
  occupancy?: {
    idx: number;
    of: number;
    /** The device's key (#918 slice 3): the bare IP for the first, `ip@<start>` for a later one. */
    key: string;
    startsAt?: number;
    endsAt?: number;
  };
  // ── Cluster fields — only set on synthetic cluster nodes ─────────────────
  /** True when this node represents a collapsed /24 subnet cluster. */
  isCluster?: boolean;
  /** Cluster identifier, e.g. "cluster:192.168.1.0/24". */
  clusterId?: string;
  /** Number of real nodes inside this cluster. */
  memberCount?: number;
  /** IDs of the real nodes inside this cluster. */
  memberIds?: string[];
  /** Breakdown of roles among cluster members. */
  roleBreakdown?: { client: number; server: number; both: number; unknown: number };
  /** Top protocols seen on edges between cluster members. */
  dominantProtocols?: string[];
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  label: string;
  data: EdgeData;
}

export interface EdgeData {
  protocol: string;
  appName?: string;
  packetCount: number;
  totalBytes: number;
  conversationId: string;
  bidirectional: boolean;
  /** When the conversation started and ended, epoch ms, for the time axis. */
  startTime?: number;
  endTime?: number;
  /**
   * How long the edge carried traffic, in ms: the sum of its conversations' durations when it
   * merges several. Undefined means one conversation's endTime − startTime.
   */
  activeMs?: number;
  // Extra conversation fields for filtering
  srcPort?: number;
  dstPort?: number;
  l7Protocol?: string;
  category?: string;
  flowRisks?: string[];
  customSignatures?: string[];
  suricataAlerts?: string[];
  detectedFileTypes?: string[];
  srcCountry?: string;
  dstCountry?: string;
  hasRisks?: boolean;
  /** Which file(s) this edge appears in — set only in compare mode. */
  sources?: string[];
}

export interface NetworkGraphData {
  nodes: GraphNode[];
  edges: GraphEdge[];
  stats: NetworkStats;
  isLimited?: boolean;
  totalConversations?: number;
  displayedConversations?: number;
  /** Number of nodes hidden by the significance filter (0 when all nodes are shown). */
  hiddenNodes?: number;
  /** The actual hidden node objects (not rendered due to significance cap). */
  hiddenNodesList?: GraphNode[];
  /** Edges where exactly one endpoint is a hidden node (cross-boundary edges). */
  crossEdges?: GraphEdge[];
  /** One device on two shown nodes: it moved to another address in the capture. */
  deviceLinks?: DeviceLink[];
}

/**
 * The same device (by MAC) on two nodes: it left one address and took another during the capture.
 * Drawn as a dashed line between the nodes, labelled with when it moved.
 */
/** The network graph's layouts: circular, hierarchical (dagre), and the grouped network map. */
export type GraphLayoutType = 'circular' | 'hierarchicalTd' | 'grouped';

export interface DeviceLink {
  from: string;
  to: string;
  mac: string;
  /** When it arrived on the new address, epoch ms. */
  at: number;
  /** "moved 11:05", plus a rename when its hostname changed. */
  label: string;
  /** A later move between the same two nodes: drawn under the first one's label, not with its own. */
  hideLabel?: boolean;
}

export interface NetworkStats {
  totalNodes: number;
  totalEdges: number;
  totalPackets: number;
  totalBytes: number;
  protocolBreakdown: { [protocol: string]: number };
  isLimited?: boolean;
  totalConversations?: number;
  displayedConversations?: number;
}

export interface NodeMap {
  [ip: string]: GraphNode;
}
