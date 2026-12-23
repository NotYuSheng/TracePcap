import type { DeviceLink, GraphEdge, GraphNode } from '../types';

/**
 * One node per device (#648): a device that moved address during the capture is drawn on each
 * address it used, joined by a dashed "same device" link. Collapsed, it is one node on the address
 * it moved to last; its other addresses are listed on that node (`deviceAddresses`), its
 * conversations move onto it, and its moves stay on it for the details panel.
 *
 * Only the links between nodes both present are followed, so a filtered-out address stays out.
 * Pure: nodes and edges in, new nodes and edges out; the inputs are not changed.
 */
export function collapseDevices(
  nodes: GraphNode[],
  edges: GraphEdge[],
  links: DeviceLink[],
): { nodes: GraphNode[]; edges: GraphEdge[]; merged: number } {
  const present = new Set(nodes.map(n => n.id));
  const parent = new Map<string, string>();
  const find = (x: string): string => {
    let r = x;
    while (parent.get(r) !== undefined && parent.get(r) !== r) r = parent.get(r)!;
    return r;
  };
  // Where each device ended up: the node it arrived on last.
  const latestArrival = new Map<string, number>();
  const involved = new Set<string>();
  for (const l of links) {
    if (!present.has(l.from) || !present.has(l.to) || l.from === l.to) continue;
    involved.add(l.from);
    involved.add(l.to);
    const a = find(l.from);
    const b = find(l.to);
    if (a !== b) parent.set(a, b);
    latestArrival.set(l.to, Math.max(latestArrival.get(l.to) ?? -Infinity, l.at));
  }
  if (involved.size === 0) return { nodes, edges, merged: 0 };

  const groups = new Map<string, string[]>();
  for (const n of nodes) {
    if (!involved.has(n.id)) continue;
    const root = find(n.id);
    groups.set(root, [...(groups.get(root) ?? []), n.id]);
  }
  // Each member → the node that stands for its device.
  const keeper = new Map<string, string>();
  for (const members of groups.values()) {
    const keep = members.reduce((best, id) =>
      (latestArrival.get(id) ?? -Infinity) > (latestArrival.get(best) ?? -Infinity) ? id : best,
    );
    for (const id of members) keeper.set(id, keep);
  }

  const byId = new Map(nodes.map(n => [n.id, n]));
  const out: GraphNode[] = [];
  let merged = 0;
  for (const n of nodes) {
    const keep = keeper.get(n.id);
    if (keep === undefined) {
      out.push(n);
      continue;
    }
    if (keep !== n.id) {
      merged++;
      continue;
    }
    const others = (groups.get(find(n.id)) ?? []).filter(id => id !== n.id).map(id => byId.get(id)!);
    const sum = (f: (d: GraphNode['data']) => number) => others.reduce((t, o) => t + f(o.data), f(n.data));
    out.push({
      ...n,
      data: {
        ...n.data,
        deviceAddresses: [...new Set(others.map(o => o.data.ip).filter(ip => ip && ip !== n.data.ip))],
        deviceMemberIds: others.map(o => o.id),
        packetsSent: sum(d => d.packetsSent),
        packetsReceived: sum(d => d.packetsReceived),
        bytesSent: sum(d => d.bytesSent),
        bytesReceived: sum(d => d.bytesReceived),
        totalBytes: sum(d => d.totalBytes),
        protocols: [...new Set([n.data.protocols, ...others.map(o => o.data.protocols)].flat())],
      },
    });
  }

  const outEdges: GraphEdge[] = [];
  for (const e of edges) {
    const source = keeper.get(e.source) ?? e.source;
    const target = keeper.get(e.target) ?? e.target;
    // A conversation between two addresses of one device has nowhere to go.
    if (source === target) continue;
    outEdges.push(source === e.source && target === e.target ? e : { ...e, source, target });
  }
  return { nodes: out, edges: outEdges, merged };
}
