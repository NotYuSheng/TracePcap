import dagre from '@dagrejs/dagre';

/**
 * The network graph's Hierarchical layout: a layered (Sugiyama) drawing from dagre, top to bottom.
 * Pure, so it runs in a worker (hierarchicalLayout.worker.ts) and in tests.
 *
 * - Each separate cluster of hosts is laid out alone, then the clusters are packed in rows.
 * - Rows are spread apart until the drawing is no wider than {@link MAX_ASPECT}:1. A hub that
 *   talks to hundreds of hosts puts them all in one row, and fitted to the screen a 30:1 band
 *   is a line.
 * - `longest-path` ranking: dagre's default (network simplex) took 157 s on 5,000 hosts; this
 *   takes 23 s, and the drawings are as readable.
 */

export interface LayoutEdge {
  source: string;
  target: string;
}

export type Positions = Record<string, { x: number; y: number }>;

const NODE_SIZE = 36; // bounding box for spacing; the rendered node is 24–36 px across
const NODE_GAP = 40;
const ROW_GAP = 80;
const CLUSTER_GAP = 80;
export const MAX_ASPECT = 3;

export function hierarchicalLayout(nodes: string[], edges: LayoutEdge[]): Positions {
  const known = new Set(nodes);
  const links = edges.filter(e => e.source !== e.target && known.has(e.source) && known.has(e.target));
  const clusters = components(nodes, links).map(c => layOutCluster(c, links));
  return spread(pack(clusters));
}

/** The graph's connected clusters, largest first. */
function components(nodes: string[], edges: LayoutEdge[]): string[][] {
  const adjacent = new Map<string, string[]>(nodes.map(n => [n, []]));
  for (const e of edges) {
    adjacent.get(e.source)!.push(e.target);
    adjacent.get(e.target)!.push(e.source);
  }
  const seen = new Set<string>();
  const out: string[][] = [];
  for (const start of nodes) {
    if (seen.has(start)) continue;
    seen.add(start);
    const cluster: string[] = [];
    const stack = [start];
    while (stack.length) {
      const n = stack.pop()!;
      cluster.push(n);
      for (const m of adjacent.get(n)!) {
        if (!seen.has(m)) {
          seen.add(m);
          stack.push(m);
        }
      }
    }
    out.push(cluster);
  }
  return out.sort((a, b) => b.length - a.length);
}

interface Cluster {
  pos: Positions; // from (0, 0)
  width: number;
  height: number;
}

function layOutCluster(cluster: string[], edges: LayoutEdge[]): Cluster {
  const members = new Set(cluster);
  const g = new dagre.graphlib.Graph({ multigraph: true });
  g.setGraph({ rankdir: 'TB', nodesep: NODE_GAP, ranksep: ROW_GAP, ranker: 'longest-path' });
  g.setDefaultEdgeLabel(() => ({}));
  for (const n of cluster) g.setNode(n, { width: NODE_SIZE, height: NODE_SIZE });
  edges.forEach((e, i) => {
    if (members.has(e.source)) g.setEdge(e.source, e.target, {}, String(i));
  });
  dagre.layout(g);
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  for (const n of cluster) {
    const { x, y } = g.node(n);
    minX = Math.min(minX, x); minY = Math.min(minY, y);
    maxX = Math.max(maxX, x); maxY = Math.max(maxY, y);
  }
  const pos: Positions = {};
  for (const n of cluster) {
    const { x, y } = g.node(n);
    pos[n] = { x: x - minX, y: y - minY };
  }
  return { pos, width: maxX - minX + NODE_SIZE, height: maxY - minY + NODE_SIZE };
}

/** Clusters left to right, wrapping into rows about as wide as the whole is roughly square. */
function pack(clusters: Cluster[]): Positions {
  const area = clusters.reduce((a, c) => a + c.width * c.height, 0);
  const rowWidth = Math.max(Math.sqrt(area) * 1.6, ...clusters.map(c => c.width));
  const out: Positions = {};
  let x = 0, y = 0, rowHeight = 0;
  for (const c of clusters) {
    if (x > 0 && x + c.width > rowWidth) {
      x = 0;
      y += rowHeight + CLUSTER_GAP;
      rowHeight = 0;
    }
    for (const [n, p] of Object.entries(c.pos)) out[n] = { x: p.x + x, y: p.y + y };
    x += c.width + CLUSTER_GAP;
    rowHeight = Math.max(rowHeight, c.height);
  }
  return out;
}

function spread(pos: Positions): Positions {
  const ps = Object.values(pos);
  if (ps.length < 2) return pos;
  const width = Math.max(...ps.map(p => p.x)) - Math.min(...ps.map(p => p.x));
  const height = Math.max(...ps.map(p => p.y)) - Math.min(...ps.map(p => p.y));
  if (height === 0 || width / height <= MAX_ASPECT) return pos;
  const f = width / MAX_ASPECT / height;
  return Object.fromEntries(Object.entries(pos).map(([n, p]) => [n, { x: p.x, y: p.y * f }]));
}
