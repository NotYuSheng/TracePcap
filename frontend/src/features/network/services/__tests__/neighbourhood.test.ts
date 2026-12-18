import { applyFocus, shortestRoutes, withinHops } from '../neighbourhood';

// a - b - c - d, and a - e - d (two routes a→d of 3 and 2 hops), and f alone with g.
const edges = [
  { source: 'a', target: 'b' }, { source: 'b', target: 'c' }, { source: 'c', target: 'd' },
  { source: 'e', target: 'a' }, { source: 'e', target: 'd' }, { source: 'f', target: 'g' },
];
const nodes = ['a', 'b', 'c', 'd', 'e', 'f', 'g'].map(id => ({ id }));

describe('relational selection (#647)', () => {
  it('walks hops either way round', () => {
    expect([...withinHops(['a'], edges, 1)].sort()).toEqual(['a', 'b', 'e']);
    expect([...withinHops(['a'], edges, 2)].sort()).toEqual(['a', 'b', 'c', 'd', 'e']);
    expect([...withinHops(['a', 'f'], edges, 1)].sort()).toEqual(['a', 'b', 'e', 'f', 'g']);
  });

  it('keeps the shortest routes only, and says when there are none', () => {
    const r = shortestRoutes('a', 'd', edges)!;
    expect(r.hops).toBe(2);
    expect([...r.nodes].sort()).toEqual(['a', 'd', 'e']);
    expect(r.links.size).toBe(2);
    expect(shortestRoutes('a', 'f', edges)).toBeNull();
  });

  it('applies a focus to nodes and edges, and nothing without one', () => {
    expect(applyFocus(null, nodes, edges).nodes).toHaveLength(7);
    const hop = applyFocus({ kind: 'hops', ids: ['a'], depth: 1 }, nodes, edges);
    expect(hop.nodes.map(n => n.id).sort()).toEqual(['a', 'b', 'e']);
    expect(hop.edges).toHaveLength(2);
    const path = applyFocus({ kind: 'path', from: 'a', to: 'd' }, nodes, edges);
    expect(path.nodes.map(n => n.id).sort()).toEqual(['a', 'd', 'e']);
    expect(applyFocus({ kind: 'path', from: 'a', to: 'g' }, nodes, edges).empty).toBe(true);
  });

  it('reaches a broadcast address but never routes through one', () => {
    const viaBroadcast = [{ source: 'x', target: 'bcast' }, { source: 'y', target: 'bcast' }, { source: 'x', target: 'm' }, { source: 'm', target: 'y' }];
    const host = (id: string) => id !== 'bcast';
    expect([...withinHops(['x'], viaBroadcast, 2, host)].sort()).toEqual(['bcast', 'm', 'x', 'y']);
    expect([...withinHops(['x'], viaBroadcast.slice(0, 2), 2, host)].sort()).toEqual(['bcast', 'x']);
    const r = shortestRoutes('x', 'y', viaBroadcast, host)!;
    expect(r.hops).toBe(2);
    expect([...r.nodes].sort()).toEqual(['m', 'x', 'y']);
    expect(shortestRoutes('x', 'y', viaBroadcast.slice(0, 2), host)).toBeNull();
  });
});
