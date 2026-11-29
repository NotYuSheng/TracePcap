import { describe, expect, it } from 'vitest';
import { hierarchicalLayout, MAX_ASPECT } from '../hierarchicalLayout';

describe('hierarchicalLayout', () => {
  it('puts a client above the servers it talks to', () => {
    const p = hierarchicalLayout(['c', 's1', 's2'], [
      { source: 'c', target: 's1' },
      { source: 'c', target: 's2' },
    ]);
    expect(p.c.y).toBeLessThan(p.s1.y);
    expect(p.s1.y).toBe(p.s2.y);
    expect(p.s1.x).not.toBe(p.s2.x);
  });

  it('places every node, including ones with no edges, and ignores self-loops and strangers', () => {
    const p = hierarchicalLayout(['a', 'b', 'alone'], [
      { source: 'a', target: 'b' },
      { source: 'a', target: 'a' },
      { source: 'a', target: 'not-a-node' },
    ]);
    expect(Object.keys(p).sort()).toEqual(['a', 'alone', 'b']);
    // No two hosts on the same spot.
    expect(new Set(Object.values(p).map(v => `${v.x},${v.y}`)).size).toBe(3);
  });

  it('keeps separate clusters apart', () => {
    const p = hierarchicalLayout(['a', 'b', 'c', 'd'], [
      { source: 'a', target: 'b' },
      { source: 'c', target: 'd' },
    ]);
    const left = Math.max(p.a.x, p.b.x) < Math.min(p.c.x, p.d.x);
    const right = Math.max(p.c.x, p.d.x) < Math.min(p.a.x, p.b.x);
    expect(left || right).toBe(true);
  });

  it(`spreads a hub's fan-out so the drawing is no wider than ${MAX_ASPECT}:1`, () => {
    const leaves = Array.from({ length: 200 }, (_, i) => `l${i}`);
    const p = hierarchicalLayout(['hub', ...leaves], leaves.map(l => ({ source: 'hub', target: l })));
    const xs = Object.values(p).map(v => v.x), ys = Object.values(p).map(v => v.y);
    const width = Math.max(...xs) - Math.min(...xs), height = Math.max(...ys) - Math.min(...ys);
    expect(width / height).toBeCloseTo(MAX_ASPECT, 5);
  });

  it('lays out a scan-sized graph of lone hosts without running out of arguments', () => {
    const nodes = Array.from({ length: 150_000 }, (_, i) => `h${i}`);
    const p = hierarchicalLayout(nodes, [{ source: 'h0', target: 'h1' }]);
    expect(Object.keys(p)).toHaveLength(150_000);
    expect(p.h0.y).toBeLessThan(p.h1.y);
  });

  it('returns nothing for an empty graph', () => {
    expect(hierarchicalLayout([], [])).toEqual({});
  });
});
