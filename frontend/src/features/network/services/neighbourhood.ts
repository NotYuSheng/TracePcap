/**
 * Relational selection on the network graph (#647): the hosts around a focus, and the routes
 * between two hosts. Over the edges the graph draws, after its other filters, so the two compose.
 *
 * What it walks is observed adjacency in this capture: a host's other contacts may simply be
 * outside the capture window, so a view built from this is "seen talking", never "all it talks to".
 */

/** What the graph is focused on: hosts within N hops of a set, or the routes between two hosts. */
export type GraphFocus =
  | { kind: 'hops'; ids: string[]; depth: number }
  | { kind: 'path'; from: string; to: string };

interface Linked {
  source: string;
  target: string;
}

function adjacency(edges: readonly Linked[]): Map<string, Set<string>> {
  const adj = new Map<string, Set<string>>();
  const link = (a: string, b: string) => {
    if (!adj.has(a)) adj.set(a, new Set());
    adj.get(a)!.add(b);
  };
  for (const e of edges) {
    if (e.source === e.target) continue;
    link(e.source, e.target);
    link(e.target, e.source);
  }
  return adj;
}

/**
 * Whether a walk may pass through a node. A broadcast or multicast address links every host that
 * used it, so passing through one would make any two of them "two hops apart" with no route at all:
 * such a node can be reached, as a contact, but not crossed.
 */
export type Passable = (id: string) => boolean;

const anyNode: Passable = () => true;

/** Hops from the start set to every node it reaches (either direction: who talked, not who began). */
function distances(
  starts: Iterable<string>,
  adj: Map<string, Set<string>>,
  max = Infinity,
  through: Passable = anyNode,
): Map<string, number> {
  const dist = new Map<string, number>();
  const queue: string[] = [];
  for (const s of starts) {
    if (!dist.has(s)) {
      dist.set(s, 0);
      queue.push(s);
    }
  }
  for (let i = 0; i < queue.length; i++) {
    const u = queue[i];
    const d = dist.get(u)!;
    if (d >= max) continue;
    if (d > 0 && !through(u)) continue; // reached, not crossed
    for (const v of adj.get(u) ?? []) {
      if (!dist.has(v)) {
        dist.set(v, d + 1);
        queue.push(v);
      }
    }
  }
  return dist;
}

/** The hosts within {@code depth} hops of any of {@code ids}, the ids included. */
export function withinHops(
  ids: readonly string[],
  edges: readonly Linked[],
  depth: number,
  through: Passable = anyNode,
): Set<string> {
  return new Set(distances(ids, adjacency(edges), depth, through).keys());
}

/**
 * The hosts and links on every shortest route from {@code from} to {@code to}, and its length in
 * hops; null when nothing in the capture connects them. A node is on one when its distance from
 * each end adds up to the route's length; a link, when it steps one hop closer.
 */
export function shortestRoutes(
  from: string,
  to: string,
  edges: readonly Linked[],
  through: Passable = anyNode,
): { nodes: Set<string>; links: Set<string>; hops: number } | null {
  const adj = adjacency(edges);
  const fromA = distances([from], adj, Infinity, through);
  const hops = fromA.get(to);
  if (hops === undefined) return null;
  const fromB = distances([to], adj, Infinity, through);
  const nodes = new Set<string>();
  for (const [n, d] of fromA) {
    const between = n !== from && n !== to;
    if ((!between || through(n)) && d + (fromB.get(n) ?? Infinity) === hops) nodes.add(n);
  }
  const links = new Set<string>();
  for (const e of edges) {
    if (!nodes.has(e.source) || !nodes.has(e.target)) continue;
    const a = fromA.get(e.source), b = fromB.get(e.target);
    const c = fromA.get(e.target), d = fromB.get(e.source);
    if ((a !== undefined && b !== undefined && a + 1 + b === hops) || (c !== undefined && d !== undefined && c + 1 + d === hops)) {
      links.add(linkKey(e));
    }
  }
  return { nodes, links, hops };
}

/** An edge's identity for route membership: its two ends, either way round. */
export function linkKey(e: Linked): string {
  return e.source < e.target ? `${e.source}\u0000${e.target}` : `${e.target}\u0000${e.source}`;
}

/** Applies a focus to the graph's nodes and edges; unchanged when there's none. */
export function applyFocus<N extends { id: string }, E extends Linked>(
  focus: GraphFocus | null,
  nodes: N[],
  edges: E[],
  through: Passable = anyNode,
): { nodes: N[]; edges: E[]; empty: boolean; hops?: number } {
  if (!focus) return { nodes, edges, empty: false };
  if (focus.kind === 'hops') {
    const keep = withinHops(focus.ids, edges, focus.depth, through);
    const kept = nodes.filter(n => keep.has(n.id));
    return { nodes: kept, edges: edges.filter(e => keep.has(e.source) && keep.has(e.target)), empty: kept.length === 0 };
  }
  const routes = shortestRoutes(focus.from, focus.to, edges, through);
  if (!routes) return { nodes: [], edges: [], empty: true };
  return {
    nodes: nodes.filter(n => routes.nodes.has(n.id)),
    edges: edges.filter(e => routes.links.has(linkKey(e))),
    empty: false,
    hops: routes.hops,
  };
}
