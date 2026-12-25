import { formatClock } from '@/utils/formatters/time';
import { isIdsAlertRisk } from '@utils/idsAlerts';
import type { Conversation, AnalysisSummary, HostClassification, HostIdentity } from '@/types';
import type { NodeRole } from '@/features/insights/types/insights.types';
import type {
  GraphNode,
  GraphEdge,
  NetworkGraphData,
  DeviceLink,
  NetworkStats,
  NodeData,
  NodeMap,
  NodeType,
} from '../types';
import { nodeIdentityKey } from '@/utils/deviceType';
import { parseDateTime } from '@/utils/dateUtils';
import type { DeviceMove, Occupancy, ReusedAddress } from '@/features/occupancy/occupancyService';
import { isUnspecified } from '@/utils/ipClassification';

/** One device's stretch on a reused address, with its times as epoch ms like a conversation's. */
interface OccupancySpan {
  occ: Occupancy;
  startsAt?: number;
  endsAt?: number;
}

/**
 * Addresses that more than one device held (#918 slice 2), by IP: each device's stretch, in time
 * order. An address one device held throughout isn't in the map and keeps one node keyed by its IP.
 */
function occupancySpans(reused?: ReusedAddress[]): Map<string, OccupancySpan[]> {
  const out = new Map<string, OccupancySpan[]>();
  for (const a of reused ?? []) {
    if (!a.occupancies || a.occupancies.length < 2) continue;
    out.set(
      a.ip,
      [...a.occupancies]
        .sort((x, y) => x.idx - y.idx)
        .map(occ => ({
          occ,
          startsAt: occ.startsAt ? parseDateTime(occ.startsAt) : undefined,
          endsAt: occ.endsAt ? parseDateTime(occ.endsAt) : undefined,
        })),
    );
  }
  return out;
}

/**
 * The node id for an address in one conversation: the IP, or `ip@idx` for its device then. A device
 * on one of several networks sharing the range (#462) is picked by the MAC on the address's side of
 * the conversation; one over time, by when the conversation started.
 */
export function occupancyNodeId(
  ip: string,
  startTime: number,
  spans: Map<string, OccupancySpan[]>,
  mac?: string,
): string {
  const list = spans.get(ip);
  if (!list) return ip;
  const byNetwork = list.some(s => s.occ.networkMacs && s.occ.networkMacs.length > 0);
  const hit = byNetwork
    ? (mac ? list.find(s => s.occ.networkMacs?.includes(mac.toLowerCase())) : undefined) ?? list[0]
    : list.find(
        s => (s.startsAt == null || startTime >= s.startsAt) && (s.endsAt == null || startTime < s.endsAt),
      ) ?? list[0];
  return `${ip}@${hit.occ.idx}`;
}


/**
 * Past this many unanswered clients, they are drawn as one node: hundreds of made-up MACs asking
 * for an address is a DHCP starvation attack, and one node per MAC would bury the map.
 */
export const UNANSWERED_COLLAPSE = 20;
export const UNANSWERED_ID = 'unanswered-dhcp-clients';

/**
 * Where each MAC that asked for an address from 0.0.0.0 ended up: the addresses it later sent from,
 * by when it was first seen on each. A request belongs to the next address its MAC used (the one
 * the server gave it); when the MAC never used one, nothing answered it.
 */
export function unaddressedHomes(conversations: Conversation[]) {
  const firstSeen = new Map<string, Map<string, number>>();
  const asking = new Set<string>();
  for (const c of conversations) {
    for (const e of c.endpoints) {
      if (!e.mac) continue;
      const mac = e.mac.toLowerCase();
      if (isUnspecified(e.ip)) {
        asking.add(mac);
        continue;
      }
      // Only the sender's own MAC is that host's: a received endpoint's MAC can be the router's.
      if (e !== c.endpoints[0]) continue;
      const byIp = firstSeen.get(mac) ?? new Map<string, number>();
      const prev = byIp.get(e.ip);
      if (prev == null || c.startTime < prev) byIp.set(e.ip, c.startTime);
      firstSeen.set(mac, byIp);
    }
  }
  const unanswered = [...asking].filter(m => !firstSeen.has(m));
  return {
    unansweredCount: unanswered.length,
    collapsed: unanswered.length > UNANSWERED_COLLAPSE,
    homeOf(mac: string, at: number): { ip: string; at: number } | null {
      const byIp = firstSeen.get(mac);
      if (!byIp) return null;
      const seen = [...byIp].map(([ip, t]) => ({ ip, at: t })).sort((a, b) => a.at - b.at);
      return seen.find(s => s.at >= at) ?? seen[seen.length - 1];
    },
  };
}

/** MAC address regex — identifies nodes that have no IP and are addressed by MAC only */
const MAC_REGEX = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/i;

function isMacAddress(id: string): boolean {
  return MAC_REGEX.test(id);
}

/**
 * Create a new graph node from a network endpoint
 */
function createNode(ip: string, hostname?: string, mac?: string): GraphNode {
  const isL2 = isMacAddress(ip);
  return {
    id: ip,
    label: hostname || ip,
    data: {
      ip,
      mac: isL2 ? ip : mac, // for MAC-identified nodes, the "ip" field IS the MAC
      hostname,
      isL2,
      packetsSent: 0,
      packetsReceived: 0,
      bytesSent: 0,
      bytesReceived: 0,
      totalBytes: 0,
      role: 'unknown',
      protocols: [],
      connections: 0,
      nodeType: isL2 ? 'l2-device' : 'unknown',
      nodeTypeEvidence: { ndpiApps: [] },
    },
  };
}

/**
 * Update node statistics based on conversation data
 */
function updateNodeStats(
  node: GraphNode,
  conversation: Conversation,
  direction: 'sent' | 'received',
  protocol: string
) {
  if (direction === 'sent') {
    node.data.packetsSent += conversation.packetCount;
    node.data.bytesSent += conversation.totalBytes;
  } else {
    node.data.packetsReceived += conversation.packetCount;
    node.data.bytesReceived += conversation.totalBytes;
  }

  node.data.totalBytes = node.data.bytesSent + node.data.bytesReceived;

  // Add protocol if not already tracked
  if (!node.data.protocols.includes(protocol)) {
    node.data.protocols.push(protocol);
  }

  node.data.connections += 1;
}

/**
 * Create a graph edge from a conversation
 */
function createEdge(conversation: Conversation, srcIp: string, dstIp: string): GraphEdge {
  const protocol = conversation.protocol.name.toUpperCase();
  const rawName = conversation.appName ?? protocol;
  const labelName = rawName.charAt(0).toUpperCase() + rawName.slice(1);

  const flowRisks = conversation.flowRisks ?? [];
  return {
    id: conversation.id,
    source: srcIp,
    target: dstIp,
    label: `${labelName} (${conversation.packetCount})`,
    data: {
      protocol,
      appName: conversation.appName,
      packetCount: conversation.packetCount,
      totalBytes: conversation.totalBytes,
      conversationId: conversation.id,
      bidirectional: conversation.direction === 'bidirectional',
      startTime: conversation.startTime,
      endTime: conversation.endTime,
      srcPort: conversation.endpoints[0]?.port,
      dstPort: conversation.endpoints[1]?.port,
      l7Protocol: conversation.tsharkProtocol,
      category: conversation.category,
      flowRisks,
      customSignatures: conversation.customSignatures ?? [],
      suricataAlerts: conversation.suricataAlerts ?? [],
      detectedFileTypes: conversation.detectedFileTypes ?? [],
      srcCountry: conversation.srcGeo?.countryCode,
      dstCountry: conversation.dstGeo?.countryCode,
      // An nDPI risk, or a Suricata alert above informational (#452).
      hasRisks: flowRisks.length > 0 || (conversation.suricataAlerts ?? []).some(isIdsAlertRisk),
    },
  };
}

/**
 * Calculate network statistics from nodes and edges
 */
function calculateNetworkStats(nodeMap: NodeMap, edges: GraphEdge[]): NetworkStats {
  const nodes = Array.from(Object.values(nodeMap));
  const protocolBreakdown: { [protocol: string]: number } = {};

  // Calculate total packets and bytes
  const totalPackets = nodes.reduce((sum, node) => sum + node.data.packetsSent, 0);
  const totalBytes = nodes.reduce((sum, node) => sum + node.data.bytesSent, 0);

  // Calculate protocol breakdown
  edges.forEach(edge => {
    const protocol = edge.data.protocol;
    protocolBreakdown[protocol] = (protocolBreakdown[protocol] || 0) + edge.data.packetCount;
  });

  return {
    totalNodes: nodes.length,
    totalEdges: edges.length,
    totalPackets,
    totalBytes,
    protocolBreakdown,
  };
}

/**
 * Determine final node role based on observed behavior
 */
/**
 * Records what one conversation says about a node's role, using who opened it (#496).
 *
 * <p>This replaces a pair of functions that guessed from port numbers — "< 1024 means server",
 * then ORed 'server' across *both* endpoints, so a host talking from :51000 to a router's :80 was
 * itself marked a server. The guess existed because the real signal was destroyed at parse time;
 * now the backend records who sent SYN without ACK, so we can just read it.
 *
 * <p>Roles accumulate across flows rather than being overwritten: a host that opens some
 * connections and answers others is genuinely 'both', and the last conversation parsed should not
 * decide. A node whose flows carry no initiator (UDP, ARP, a capture that joined mid-stream) keeps
 * whatever it had — unknown is the honest answer, and guessing is what this removes.
 */
function applyRoleFromInitiator(node: GraphNode, conv: Conversation) {
  if (node.data.isL2) return;
  if (!conv.initiatorIp) return; // unknown — say nothing rather than guess

  const isInitiator = conv.initiatorIp === node.data.ip;
  const roleHere: 'client' | 'server' = isInitiator ? 'client' : 'server';

  // The measured facts behind the role — surfaced as Behaviour evidence in the details panel.
  if (isInitiator) {
    node.data.initiatedConversations = (node.data.initiatedConversations ?? 0) + 1;
  } else {
    node.data.answeredConversations = (node.data.answeredConversations ?? 0) + 1;
  }

  // 'unknown' is the initial value AND a truthy string, so a bare `!role` check would skip the
  // first assignment and mark every node 'both' on its second flow — which would defeat the whole
  // point of reading the fact. Treat 'unknown' as "not yet set".
  if (!node.data.role || node.data.role === 'unknown') {
    node.data.role = roleHere;
  } else if (node.data.role !== roleHere) {
    node.data.role = 'both';
  }
}

/**
 * Select the most significant nodes to render in the topology diagram.
 *
 * Significance score (0–1):
 *   0.5 × (totalBytes / maxBytes)         — traffic dominance
 *   0.3 × (nodeHasRisk ? 1 : 0)           — connected to a risky edge
 *   0.2 × (connections / maxConnections)  — structural hub-ness
 *
 * Returns the selected nodes and the count of nodes that were hidden.
 */
export function selectSignificantNodes(
  nodes: GraphNode[],
  edges: GraphEdge[],
  limit: number
): {
  significantNodes: GraphNode[];
  hiddenCount: number;
  hiddenNodesList: GraphNode[];
  crossEdges: GraphEdge[];
} {
  if (nodes.length <= limit) {
    return { significantNodes: nodes, hiddenCount: 0, hiddenNodesList: [], crossEdges: [] };
  }

  // Build per-node risk flag from edges: nDPI flow risks, IDS alerts (via hasRisks) and custom rule matches
  const nodeHasRisk = new Map<string, boolean>();
  for (const e of edges) {
    if (
      e.data.hasRisks ||
      (e.data.flowRisks?.length ?? 0) > 0 ||
      (e.data.customSignatures?.length ?? 0) > 0
    ) {
      nodeHasRisk.set(e.source, true);
      nodeHasRisk.set(e.target, true);
    }
  }

  // Normalisation denominators (avoid division by zero)
  const maxBytes = nodes.reduce((max, n) => Math.max(max, n.data.totalBytes), 1);
  const maxConns = nodes.reduce((max, n) => Math.max(max, n.data.connections), 1);

  const scored = nodes.map(n => ({
    node: n,
    score:
      0.5 * (n.data.totalBytes / maxBytes) +
      0.3 * (nodeHasRisk.get(n.id) ? 1 : 0) +
      0.2 * (n.data.connections / maxConns),
  }));

  scored.sort((a, b) => b.score - a.score);

  const significantNodes = scored.slice(0, limit).map(s => s.node);
  const sigNodeIds = new Set(significantNodes.map(n => n.id));
  const hiddenNodesList = nodes.filter(n => !sigNodeIds.has(n.id));

  // Cross-edges: exactly one endpoint is hidden (visible ↔ hidden connections)
  const crossEdges = edges.filter(e => sigNodeIds.has(e.source) !== sigNodeIds.has(e.target));

  return { significantNodes, hiddenCount: hiddenNodesList.length, hiddenNodesList, crossEdges };
}

/**
 * How many hosts the diagram draws by default: all of them. Measured in software rendering, the
 * renderer draws 19,000 hosts in 1.6s; panning slows past ~10,000 (7fps there, 5fps at 19,000),
 * and a GPU does several times better. So nothing is capped unless the analyst asks.
 */
export const DEFAULT_DIAGRAM_NODES = Number.POSITIVE_INFINITY;
/**
 * Optional "top N" choices for decluttering a big capture, offered once it has more hosts than
 * the smallest.
 */
export const NODE_LIMIT_PRESETS = [1000, 5000, 10000];

/**
 * Transform conversations into graph nodes and edges
 * @param conversations - Array of conversations to visualize
 * @param analysisSummary - Optional analysis summary used to seed unique hosts and override packet totals
 * @param maxConversations - Maximum number of conversations to render (default: 500)
 * @param hostClassifications - Optional per-IP device classifications from the backend
 * @param maxNodes - Maximum number of nodes to render (default: DEFAULT_DIAGRAM_NODES, 0 = no limit)
 */
export function buildNetworkGraph(
  conversations: Conversation[],
  analysisSummary?: AnalysisSummary,
  maxConversations: number = 500,
  hostClassifications?: HostClassification[],
  maxNodes: number = DEFAULT_DIAGRAM_NODES,
  hostIdentities?: HostIdentity[],
  nodeRoles?: NodeRole[],
  /** Addresses more than one device held: drawn as one node per device (#918 slice 2). */
  reusedAddresses?: ReusedAddress[],
  /** Devices that moved to another address: their two nodes are linked as one device. */
  deviceMoves?: DeviceMove[]
): NetworkGraphData {
  const nodeMap: NodeMap = {};
  const spans = occupancySpans(reusedAddresses);
  const unaddressed = unaddressedHomes(conversations);
  const keyOf = (ip: string, conv: Conversation): string => {
    const mac = conv.endpoints.find(e => e.ip === ip)?.mac;
    if (isUnspecified(ip)) {
      // A client asking for an address, known only by its MAC: drawn on the device the address it
      // was given belongs to, or on its own MAC node when nothing answered it.
      if (!mac) return ip;
      const home = unaddressed.homeOf(mac.toLowerCase(), conv.startTime);
      if (home) return occupancyNodeId(home.ip, home.at, spans, mac);
      return unaddressed.collapsed ? UNANSWERED_ID : mac.toLowerCase();
    }
    return occupancyNodeId(ip, conv.startTime, spans, mac);
  };
  /** Creates the node for `key`, which is an address or one device's stretch on it. */
  const ensureNode = (key: string, ip: string, hostname?: string, mac?: string) => {
    if (nodeMap[key]) return nodeMap[key];
    const node = createNode(ip, hostname, mac);
    if (key !== ip) {
      const list = spans.get(ip) ?? [];
      const span = list.find(x => `${ip}@${x.occ.idx}` === key);
      node.id = key;
      if (span) {
        node.data.occupancy = {
          idx: span.occ.idx,
          of: list.length,
          key: span.occ.key ?? (span.occ.startsAt && span.occ.boundaryKey ? `${ip}@${span.occ.boundaryKey}` : ip),
          startsAt: span.startsAt,
          endsAt: span.endsAt,
        };
        // This device's own MAC and DHCP name, not whichever the address's conversations carried first.
        node.data.mac = span.occ.mac ?? undefined;
        node.data.hostname = span.occ.hostname ?? undefined;
        // An occupant's name only ever comes from its DHCP lease (HostOccupancyService).
        node.data.hostnameSource = span.occ.hostname ? 'dhcp' : undefined;
        node.label =
          span.occ.hostname || (span.occ.network ? `${ip} · ${span.occ.network}` : `${ip} · ${span.occ.idx + 1}/${list.length}`);
      }
    }
    nodeMap[key] = node;
    return node;
  };
  const edges: GraphEdge[] = [];

  // ndpiAppSets[ip] = distinct nDPI appName values seen in any conversation involving ip
  const ndpiAppSets: Record<string, Set<string>> = {};

  // Ghost/phantom node detection tracking
  const ghostAppearsAsSrc = new Set<string>();
  const ghostAppearsAsDst = new Set<string>();
  const ghostBidirectional = new Set<string>(); // IPs involved in any truly bidirectional conv
  const ghostProtoAsSrc: Record<string, Set<string>> = {};
  const ghostProtoAsDst: Record<string, Set<string>> = {};

  // Seed all known hosts from the analysis summary so the node count matches
  // the "Unique Hosts" figure on the overview, even for hosts that fall outside
  // the conversation rendering limit below.
  if (analysisSummary?.uniqueHosts) {
    for (const host of analysisSummary.uniqueHosts) {
      // A reused address gets its per-device nodes from its conversations instead.
      // An unaddressed sender is drawn on its device or MAC (see keyOf), never as a 0.0.0.0 node.
      if (host.ip && !nodeMap[host.ip] && !spans.has(host.ip) && !isUnspecified(host.ip)) {
        nodeMap[host.ip] = createNode(host.ip, host.hostname);
      }
    }
  }

  // Limit conversations to top N by packet count for performance
  const limitedConversations =
    conversations.length > maxConversations
      ? conversations.sort((a, b) => b.packetCount - a.packetCount).slice(0, maxConversations)
      : conversations;

  // Build nodes and edges from conversations
  limitedConversations.forEach(conv => {
    const [srcEp, dstEp] = conv.endpoints;
    const protocol = conv.protocol.name.toUpperCase();
    // Node ids: the address, or the device that held it at the conversation's start (#918 slice 2).
    const src = { ...srcEp, ip: keyOf(srcEp.ip, conv) };
    const dst = { ...dstEp, ip: keyOf(dstEp.ip, conv) };

    // Create or update source node. An unaddressed sender's key is its device or its MAC, not 0.0.0.0.
    const srcAddr = isUnspecified(srcEp.ip) && src.ip !== srcEp.ip ? src.ip.split('@')[0] : srcEp.ip;
    const srcNode = ensureNode(src.ip, srcAddr, srcEp.hostname, srcEp.mac);
    if (src.ip === UNANSWERED_ID) {
      srcNode.data.isL2 = true;
      srcNode.data.nodeType = 'l2-device';
      srcNode.label = `${unaddressed.unansweredCount} devices asking for an address`;
    }
    updateNodeStats(srcNode, conv, 'sent', protocol);

    // Create or update destination node
    updateNodeStats(ensureNode(dst.ip, dstEp.ip, dstEp.hostname, dstEp.mac), conv, 'received', protocol);

    // Create edge
    edges.push(createEdge(conv, src.ip, dst.ip));

    // Ghost node detection: track per-conversation roles and directionality.
    // Use both conv.direction and a direct flowRisks check — ARP conversations
    // are never flagged with 'unidirectional_traffic' by the backend even when
    // the ARP target never replied, so we need the fallback.
    ghostAppearsAsSrc.add(src.ip);
    ghostAppearsAsDst.add(dst.ip);
    const convIsUnidirectional =
      conv.direction === 'unidirectional' ||
      (conv.flowRisks ?? []).includes('unidirectional_traffic');
    if (!convIsUnidirectional) {
      ghostBidirectional.add(src.ip);
      ghostBidirectional.add(dst.ip);
    }
    if (!ghostProtoAsSrc[src.ip]) ghostProtoAsSrc[src.ip] = new Set();
    ghostProtoAsSrc[src.ip].add(protocol);
    if (!ghostProtoAsDst[dst.ip]) ghostProtoAsDst[dst.ip] = new Set();
    ghostProtoAsDst[dst.ip].add(protocol);
  });

  // Roles are derived over EVERY conversation, not just the displayed subset. role comes from who
  // opened the connection (a MEASURED fact, #496), so it must be independent of the packet-count
  // cap that decides what fits on screen — otherwise Present is still adjudicating on a truncated
  // view, which is exactly what #521 removed everywhere else. A node whose only flows were capped
  // out has no entry in nodeMap and is skipped: it is not on the diagram to label.
  conversations.forEach(conv => {
    const sKey = keyOf(conv.endpoints[0].ip, conv);
    const dKey = keyOf(conv.endpoints[1].ip, conv);
    if (nodeMap[sKey]) applyRoleFromInitiator(nodeMap[sKey], conv);
    if (nodeMap[dKey]) applyRoleFromInitiator(nodeMap[dKey], conv);

    // Accumulate nDPI appName on BOTH endpoints — the identification is a fact about the
    // conversation, and either side "did WhatsApp on the wire" (mirrors the backend's symmetric
    // profile accumulation). Runs over the FULL conversation set, like role above: a fact must
    // not appear or vanish depending on what fit under the rendering cap (#521).
    if (conv.appName) {
      for (const ip of [sKey, dKey]) {
        if (!nodeMap[ip]) continue; // not on the diagram — nothing to annotate
        if (!ndpiAppSets[ip]) ndpiAppSets[ip] = new Set();
        ndpiAppSets[ip].add(conv.appName.toUpperCase());
      }
    }
  });

  // Node type comes from the backend's adjudicated host identity (see applyIdentities below).
  // It used to be judged here — nDPI app, then well-known port, then peer fan-out — which made
  // this a Scan-stage classifier running in the browser over a *truncated* node set, so a host
  // could classify differently depending on what else fit on screen (#521). The evidence it used
  // is the same evidence the backend already weighs, with a confidence and a contested outcome
  // this code could not express.
  //
  // ndpiAppSets is still accumulated: it populates nodeTypeEvidence, which the details panel shows
  // as *why*, and it is a fact, not a judgment.
  Object.keys(nodeMap).forEach(ip => {
    const d = nodeMap[ip].data;
    if (d.isL2) return; // L2-only nodes keep their pre-assigned type
    d.nodeTypeEvidence = {
      ndpiApps: Array.from(ndpiAppSets[ip] ?? new Set<string>()),
    };
  });

  // Compute ghost/phantom node flags for each node in the map
  Object.keys(nodeMap).forEach(ip => {
    const node = nodeMap[ip];
    const ghostFlags: string[] = [];

    const asSrc = ghostAppearsAsSrc.has(ip);
    const asDst = ghostAppearsAsDst.has(ip);
    const bidir = ghostBidirectional.has(ip);
    const dstProtos = ghostProtoAsDst[ip];
    const srcProtos = ghostProtoAsSrc[ip];

    // No response: only appears as dst in unidirectional conversations (any protocol)
    if (!asSrc && asDst && !bidir) {
      ghostFlags.push('no-response');
    }

    // ARP no-reply: only appears as dst in ARP — skip bidir check because the
    // backend never emits 'unidirectional_traffic' for ARP; dst-only is sufficient
    if (!asSrc && asDst && dstProtos?.size === 1 && dstProtos.has('ARP')) {
      ghostFlags.push('arp-no-reply');
    }

    // ICMP unreachable: subset of no-response, only ICMP protocol as dst
    if (
      !asSrc && asDst && !bidir &&
      dstProtos?.size === 1 && (dstProtos.has('ICMP') || dstProtos.has('ICMPV6'))
    ) {
      ghostFlags.push('icmp-unreachable');
    }

    // TTL exceeded: only appears as src in unidirectional ICMP (traceroute intermediate hops)
    if (
      asSrc && !asDst && !bidir &&
      srcProtos?.size === 1 && (srcProtos.has('ICMP') || srcProtos.has('ICMPV6'))
    ) {
      ghostFlags.push('ttl-exceeded');
    }

    if (ghostFlags.length > 0) {
      node.data.ghostFlags = ghostFlags;
    }
  });

  // Adjudicated identities (#512 slice 5b): the display authority where present. A HUMAN basis
  // replaces machine-derived labels outright; contested identities are rendered as contests
  // rather than asserted winners. Files analysed before the adjudicator have no identities and
  // fall back to raw classification display unchanged.
  const identityMap = hostIdentities
    ? new Map(hostIdentities.map(i => [i.ip, i]))
    : undefined;

  // Apply backend device classifications (deviceType, confidence, manufacturer)
  if (hostClassifications) {
    const classMap = new Map(hostClassifications.map(c => [c.ip, c]));
    Object.keys(nodeMap).forEach(ip => {
      // One device on a reused address takes its own classification below instead.
      if (nodeMap[ip].data.occupancy) return;
      const c = classMap.get(ip);
      if (c) {
        nodeMap[ip].data.deviceType = c.deviceType;
        nodeMap[ip].data.serviceRoles = c.serviceRoles;
        nodeMap[ip].data.deviceConfidence = c.confidence;
        nodeMap[ip].data.manufacturer = c.manufacturer;
        nodeMap[ip].data.ttl = c.ttl;
        nodeMap[ip].data.loggedInUser = c.loggedInUser;
        nodeMap[ip].data.loggedInUserSource = c.loggedInUserSource;
        nodeMap[ip].data.loggedInUserRealName = c.loggedInUserRealName;
        nodeMap[ip].data.loggedInUserCount = c.loggedInUserCount;
        if (c.mac && !nodeMap[ip].data.mac) nodeMap[ip].data.mac = c.mac;
        // The classifier's hostname identifies the host itself (DHCP/mDNS/NBNS/reverse
        // DNS) and is more authoritative than the SNI-derived conversation hostname.
        if (c.hostname) {
          nodeMap[ip].data.hostname = c.hostname;
          nodeMap[ip].data.hostnameSource = c.hostnameSource;
          if (nodeMap[ip].label === ip) nodeMap[ip].label = c.hostname;
        }
      }
    });
  }


/**
 * Projects the backend's adjudicated identity label onto a {@link NodeType} for rendering (#499).
 *
 * <p>These are two vocabularies for the same question — the adjudicator says `WEB_SERVER`, the
 * graph's config keys on `web-server` — and having them diverge is #499's "two taxonomies, both
 * containing Web Server, disagreeing on colour". The fix is not a third taxonomy: it is to make one
 * a projection of the other, so the adjudicator decides and the graph only renders.
 *
 * Unmapped or absent labels fall through to `unknown`, which is the honest answer for a host the
 * adjudicator did not classify (or a file analysed before the adjudicator existed).
 */
const IDENTITY_LABEL_TO_NODE_TYPE: Record<string, NodeType> = {
  WEB_SERVER: 'web-server',
  API_SERVER: 'web-server',
  DNS_SERVER: 'dns-server',
  ROUTER: 'router',
  SERVER: 'database-server',
  IOT: 'client',
  MOBILE: 'client',
  LAPTOP_DESKTOP: 'client',
};

function nodeTypeFromIdentityLabel(label: string | undefined): NodeType {
  if (!label) return 'unknown';
  return IDENTITY_LABEL_TO_NODE_TYPE[label] ?? 'unknown';
}

  // A device on a reused address: its own classification, from its own stretch's traffic (#918
  // slice 2). The address's classification and identity blend every device that held it, so neither
  // is applied here.
  Object.values(nodeMap).forEach(node => {
    const o = node.data.occupancy;
    if (!o) return;
    const span = spans.get(node.data.ip)?.find(x => x.occ.idx === o.idx);
    const c = span?.occ.classification;
    const address = hostClassifications?.find(h => h.ip === node.data.ip);
    if (address) node.data.serviceRoles = address.serviceRoles;
    if (!c) return;
    node.data.deviceType = c.deviceType as NodeData['deviceType'];
    node.data.deviceConfidence = c.confidence ?? undefined;
    node.data.manufacturer = c.manufacturer ?? undefined;
    node.data.ttl = c.ttl ?? undefined;
    node.data.loggedInUser = c.loggedInUser ?? undefined;
    node.data.loggedInUserCount = c.loggedInUser ? 1 : 0;
    node.data.identityLabel = c.deviceType;
    node.data.identityBasis = 'MACHINE';
    node.data.identityConfidence = c.confidence ?? undefined;
    node.data.nodeType = nodeTypeFromIdentityLabel(c.deviceType);
  });

  if (identityMap) {
    Object.keys(nodeMap).forEach(ip => {
      // A device on a reused address has its own identity, under its key (#918 slice 3), so an
      // analyst's label on one device shows on that device's node only.
      const identity = identityMap.get(nodeMap[ip].data.occupancy?.key ?? ip);
      if (!identity) return;
      const d = nodeMap[ip].data;
      d.identityLabel = identity.primaryLabel;
      d.identityBasis = identity.basis;
      d.identityConfidence = identity.confidence;
      d.identityContested = identity.contested;
      d.identityCandidates = identity.candidates ?? undefined;
      // The adjudicated identity IS what this host is — so it drives the rendered nodeType, rather
      // than the browser judging it a second time from ports and nDPI apps (#521). Present renders
      // the conclusion; it does not reach its own.
      d.nodeType = nodeTypeFromIdentityLabel(identity.primaryLabel);
      // A human-confirmed label outranks every machine-derived display value.
      if (identity.basis === 'HUMAN') d.deviceType = undefined;
    });
  }

  // Analyst-assigned role labels ("Finance DB") — display-only, for the node-label lines.
  // The endpoint already returns confirmed labels only; the roleLabel check is just null-safety.
  if (nodeRoles && nodeRoles.length > 0) {
    // MACs are case-insensitive identifiers; normalise both sides so a stored DEVICE key
    // ("A4:83:E7:…") still matches a lowercase capture-derived node MAC. Only L2 nodes join the
    // map: DEVICE roles are created for MAC-identified entities, and a shared/gateway MAC on an
    // IP node must not steal the label meant for the L2 device itself.
    const nodeByMac = new Map<string, GraphNode>();
    for (const n of Object.values(nodeMap)) {
      if (n.data.isL2 && n.data.mac) nodeByMac.set(n.data.mac.toLowerCase(), n);
    }
    for (const r of nodeRoles) {
      if (!r.roleLabel) continue;
      const roleLabel = r.roleLabel;
      const ipOfKey = r.entityKey.replace(/@.*$/, '');
      if (r.entityType === 'IP' && spans.has(ipOfKey)) {
        // A role on one device of a reused address (#918 slice 3): its key is the bare IP for the
        // first device and `ip@<start>` for a later one.
        Object.values(nodeMap).forEach(n => {
          if (n.data.occupancy?.key === r.entityKey) n.data.roleLabel = roleLabel;
        });
        continue;
      }
      const node =
        r.entityType === 'IP' ? nodeMap[r.entityKey] : nodeByMac.get(r.entityKey.toLowerCase());
      if (node) node.data.roleLabel = r.roleLabel;
    }
  }

  // Apply significance-based node cap: keep the top-N most significant nodes
  // and drop edges where either endpoint was hidden.
  const allNodes = Array.from(Object.values(nodeMap));
  const allEdges = edges;

  const { significantNodes, hiddenCount, hiddenNodesList, crossEdges } =
    // Only rank when there is something to cut: with every host shown there is nothing to score.
    maxNodes > 0 && maxNodes < allNodes.length
      ? selectSignificantNodes(allNodes, allEdges, maxNodes)
      : { significantNodes: allNodes, hiddenCount: 0, hiddenNodesList: [], crossEdges: [] };

  const sigNodeIds = new Set(significantNodes.map(n => n.id));
  const significantEdges = allEdges.filter(
    e => sigNodeIds.has(e.source) && sigNodeIds.has(e.target)
  );

  // Calculate statistics, then override packet/byte totals with the authoritative
  // figures from the analysis summary when available. The per-conversation sum
  // misses non-flow traffic (ARP, ICMP, malformed frames, etc.).
  const stats = calculateNetworkStats(nodeMap, significantEdges);
  if (analysisSummary?.totalPackets != null) {
    stats.totalPackets = analysisSummary.totalPackets;
  }

  const deviceLinks = linkMovedDevices(significantNodes, deviceMoves);

  return {
    nodes: significantNodes,
    edges: significantEdges,
    deviceLinks,
    stats,
    isLimited: conversations.length > maxConversations,
    totalConversations: conversations.length,
    displayedConversations: limitedConversations.length,
    hiddenNodes: hiddenCount,
    hiddenNodesList,
    crossEdges,
  };
}

/**
 * Links the two nodes of a device that moved to another address, and notes the move on both. A
 * node is found by its device key: the address, or its device's key when the address was shared
 * (#918). Moves whose nodes aren't both shown get no link, but the node that is shown still says
 * where the device went.
 */
export function linkMovedDevices(nodes: GraphNode[], moves?: DeviceMove[]): DeviceLink[] {
  if (!moves || moves.length === 0) return [];
  const byKey = new Map<string, GraphNode>();
  for (const n of nodes) {
    byKey.set(n.data.occupancy?.key ?? n.id, n);
    if (!n.data.occupancy) byKey.set(n.data.ip, n);
  }
  const fmt = (ms: number) => formatClock(ms, { seconds: false });
  const links: DeviceLink[] = [];
  for (const m of moves) {
    const at = parseDateTime(m.arrived);
    const from = byKey.get(m.fromKey);
    const to = byKey.get(m.toKey);
    if (from) {
      from.data.moves = [...(from.data.moves ?? []), {
        ip: m.toIp, direction: 'to', at, hostname: m.toHostname ?? undefined, evidence: m.evidence,
      }];
    }
    if (to) {
      to.data.moves = [...(to.data.moves ?? []), {
        ip: m.fromIp, direction: 'from', at, hostname: m.fromHostname ?? undefined, evidence: m.evidence,
      }];
    }
    if (from && to && from.id !== to.id) {
      const renamed =
        m.fromHostname && m.toHostname && m.fromHostname.toLowerCase() !== m.toHostname.toLowerCase()
          ? `, renamed ${m.fromHostname} → ${m.toHostname}`
          : '';
      // A device that went back and forth between the same two nodes: one label, listing every move;
      // the later moves keep their own entry (for the move animation) without a second label.
      const same = links.find(l => !l.hideLabel && ((l.from === from.id && l.to === to.id) || (l.from === to.id && l.to === from.id)));
      if (same) {
        same.label = `${same.label}, ${fmt(at)}${renamed}`;
        links.push({ from: from.id, to: to.id, mac: m.mac, at, label: same.label, hideLabel: true });
      } else {
        links.push({ from: from.id, to: to.id, mac: m.mac, at, label: `same device, moved ${fmt(at)}${renamed}` });
      }
    }
  }
  return links;
}

/** Returns true if an edge's protocol/app matches a legend key (e.g. HTTPS, ICMP, STP). */
export function edgeMatchesLegendKey(proto: string, app: string, key: string): boolean {
  if (key === 'HTTPS')
    return proto === 'HTTPS' || app.includes('TLS') || app.includes('SSL') || app.includes('HTTPS');
  if (key === 'ICMP') return proto === 'ICMP' || proto === 'ICMPV6';
  if (key === 'STP') return proto === 'STP' || proto === 'RSTP';
  return proto === key || app.includes(key);
}

/**
 * Apply the standard set of client-side network-diagram filters to a graph.
 * Used in both NetworkDiagramPage (live UI) and AnalysisPage (PDF fallback).
 * Centralised here so both sites stay in sync automatically.
 */
export function applyNetworkFilters(
  allNodes: GraphNode[],
  allEdges: GraphEdge[],
  filters: {
    hasRisksOnly: boolean;
    activeLegendProtocols: string[];
    activeAppFilters: string[];
    activeL7Protocols: string[];
    activeCategories: string[];
    activeRiskTypes: string[];
    activeCustomSigs: string[];
    activeFileTypes: string[];
    activeCountries: string[];
    activeNodeFilters: string[];
    portFilter: string;
    ipFilter: string;
    /** Ghost node flags to hide (e.g. 'no-response', 'arp-no-reply', 'ttl-exceeded', 'icmp-unreachable'). */
    activeGhostFilters?: string[];
  }
): { filteredNodes: GraphNode[]; filteredEdges: GraphEdge[] } {
  const {
    hasRisksOnly,
    activeLegendProtocols,
    activeAppFilters,
    activeL7Protocols,
    activeCategories,
    activeRiskTypes,
    activeCustomSigs,
    activeFileTypes,
    activeCountries,
    activeNodeFilters,
    portFilter,
    ipFilter,
    activeGhostFilters = [],
  } = filters;

  let fe = allEdges;

  if (hasRisksOnly) fe = fe.filter(e => e.data.hasRisks);

  if (activeLegendProtocols.length > 0)
    fe = fe.filter(e => {
      const p = e.data.protocol.toUpperCase();
      const a = (e.data.appName ?? '').toUpperCase();
      return activeLegendProtocols.some(k => edgeMatchesLegendKey(p, a, k));
    });

  if (activeAppFilters.length > 0)
    fe = fe.filter(e => activeAppFilters.includes(e.data.appName ?? ''));

  if (activeL7Protocols.length > 0)
    fe = fe.filter(e => activeL7Protocols.includes(e.data.l7Protocol ?? ''));

  if (activeCategories.length > 0)
    fe = fe.filter(e => activeCategories.includes(e.data.category ?? ''));

  if (activeRiskTypes.length > 0)
    fe = fe.filter(e => activeRiskTypes.some(r => e.data.flowRisks?.includes(r)));

  if (activeCustomSigs.length > 0)
    fe = fe.filter(e => activeCustomSigs.some(s => e.data.customSignatures?.includes(s)));

  if (activeFileTypes.length > 0)
    fe = fe.filter(e => activeFileTypes.some(f => e.data.detectedFileTypes?.includes(f)));

  if (activeCountries.length > 0)
    fe = fe.filter(
      e =>
        activeCountries.includes(e.data.srcCountry ?? '') ||
        activeCountries.includes(e.data.dstCountry ?? '')
    );

  if (activeNodeFilters.length > 0) {
    const matchIds = new Set(
      allNodes
        .filter(n =>
          activeNodeFilters.some(k => {
            if (k.startsWith('id:')) return nodeIdentityKey(n.data) === k.slice(3);
            return false;
          })
        )
        .map(n => n.id)
    );
    fe = fe.filter(e => matchIds.has(e.source) || matchIds.has(e.target));
  }

  if (portFilter) {
    const portNum = parseInt(portFilter, 10);
    if (!isNaN(portNum))
      fe = fe.filter(e => e.data.srcPort === portNum || e.data.dstPort === portNum);
  }

  // Ghost filter: hide nodes matching the active ghost types and their edges
  if (activeGhostFilters.length > 0) {
    const ghostIds = new Set(
      allNodes
        .filter(n => n.data.ghostFlags?.some(flag => activeGhostFilters.includes(flag)))
        .map(n => n.id)
    );
    fe = fe.filter(e => !ghostIds.has(e.source) && !ghostIds.has(e.target));
  }

  const visibleIds = new Set<string>();
  fe.forEach(e => { visibleIds.add(e.source); visibleIds.add(e.target); });
  let fn = allNodes.filter(n => visibleIds.has(n.id));

  if (ipFilter) {
    const ipLower = ipFilter.toLowerCase();
    const ipMatchIds = new Set(
      allNodes
        .filter(
          n =>
            n.data.ip.toLowerCase().includes(ipLower) ||
            (n.data.hostname ?? '').toLowerCase().includes(ipLower)
        )
        .map(n => n.id)
    );
    fe = fe.filter(e => ipMatchIds.has(e.source) || ipMatchIds.has(e.target));
    const ipVisibleIds = new Set<string>();
    fe.forEach(e => { ipVisibleIds.add(e.source); ipVisibleIds.add(e.target); });
    fn = allNodes.filter(n => ipVisibleIds.has(n.id) || ipMatchIds.has(n.id));
  }

  return { filteredNodes: fn, filteredEdges: fe };
}

export const networkService = {
  buildNetworkGraph,
  applyNetworkFilters,
  edgeMatchesLegendKey,
};
