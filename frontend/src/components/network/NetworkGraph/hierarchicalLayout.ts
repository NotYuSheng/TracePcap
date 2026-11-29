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
  const clusters = components(nodes, links).map(c =>
    c.nodes.length === 1
      ? { pos: { [c.nodes[0]]: { x: 0, y: 0 } }, width: NODE_SIZE, height: NODE_SIZE }
      : layOutCluster(c),
  );
  return spread(pack(clusters));
}

interface Component {
  nodes: string[];
  edges: LayoutEdge[];
}

/** The graph's connected clusters with their own edges, largest first. */
function components(nodes: string[], edges: LayoutEdge[]): Component[] {
  const adjacent = new Map<string, string[]>(nodes.map(n => [n, []]));
  for (const e of edges) {
    adjacent.get(e.source)!.push(e.target);
    adjacent.get(e.target)!.push(e.source);
  }
  const clusterOf = new Map<string, number>();
  const out: Component[] = [];
  for (const start of nodes) {
    if (clusterOf.has(start)) continue;
    const id = out.length;
    const cluster: Component = { nodes: [], edges: [] };
    out.push(cluster);
    clusterOf.set(start, id);
    const stack = [start];
    while (stack.length) {
      const n = stack.pop()!;
      cluster.nodes.push(n);
      for (const m of adjacent.get(n)!) {
        if (!clusterOf.has(m)) {
          clusterOf.set(m, id);
          stack.push(m);
        }
      }
    }
  }
  // One pass over the edges, not one per cluster: a scan has thousands of clusters.
  for (const e of edges) out[clusterOf.get(e.source)!].edges.push(e);
  return out.sort((a, b) => b.nodes.length - a.nodes.length);
}

interface Cluster {
  pos: Positions; // from (0, 0)
  width: number;
  height: number;
}

/** Min and max of x and y. A loop, not Math.max(...xs): that throws past ~120k arguments. */
function bounds(ps: Iterable<{ x: number; y: number }>) {
  let minX = Infinity, minY = Infinity, maxX = -Infinity, maxY = -Infinity;
  for (const p of ps) {
    if (p.x < minX) minX = p.x;
    if (p.x > maxX) maxX = p.x;
    if (p.y < minY) minY = p.y;
    if (p.y > maxY) maxY = p.y;
  }
  return { minX, minY, maxX, maxY };
}

function layOutCluster({ nodes, edges }: Component): Cluster {
  const g = new dagre.graphlib.Graph({ multigraph: true });
  g.setGraph({ rankdir: 'TB', nodesep: NODE_GAP, ranksep: ROW_GAP, ranker: 'longest-path' });
  g.setDefaultEdgeLabel(() => ({}));
  for (const n of nodes) g.setNode(n, { width: NODE_SIZE, height: NODE_SIZE });
  edges.forEach((e, i) => g.setEdge(e.source, e.target, {}, String(i)));
  dagre.layout(g);
  const { minX, minY, maxX, maxY } = bounds(nodes.map(n => g.node(n)));
  const pos: Positions = {};
  for (const n of nodes) {
    const { x, y } = g.node(n);
    pos[n] = { x: x - minX, y: y - minY };
  }
  return { pos, width: maxX - minX + NODE_SIZE, height: maxY - minY + NODE_SIZE };
}

/** Clusters left to right, wrapping into rows about as wide as the whole is roughly square. */
function pack(clusters: Cluster[]): Positions {
  let area = 0, widest = 0;
  for (const c of clusters) {
    area += c.width * c.height;
    widest = Math.max(widest, c.width);
  }
  const rowWidth = Math.max(Math.sqrt(area) * 1.6, widest);
  const out: Positions = {};
  let x = 0, y = 0, rowHeight = 0;
  for (const c of clusters) {
    if (x > 0 && x + c.width > rowWidth) {
      x = 0;
      y += rowHeight + CLUSTER_GAP;
      rowHeight = 0;
    }
    for (const n in c.pos) out[n] = { x: c.pos[n].x + x, y: c.pos[n].y + y };
    x += c.width + CLUSTER_GAP;
    rowHeight = Math.max(rowHeight, c.height);
  }
  return out;
}

function spread(pos: Positions): Positions {
  const { minX, minY, maxX, maxY } = bounds(Object.values(pos));
  const width = maxX - minX, height = maxY - minY;
  if (!(height > 0) || width / height <= MAX_ASPECT) return pos;
  const f = width / MAX_ASPECT / height;
  for (const n in pos) pos[n] = { x: pos[n].x, y: pos[n].y * f };
  return pos;
}
