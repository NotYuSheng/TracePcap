import { describe, expect, it } from 'vitest';
import type { DeviceLink, GraphEdge, GraphNode } from '../../types';
import { collapseDevices } from '../collapseDevices';

const node = (id: string, bytes = 10): GraphNode =>
  ({
    id,
    label: id,
    data: {
      ip: id, packetsSent: 1, packetsReceived: 1, bytesSent: bytes, bytesReceived: bytes, totalBytes: 2 * bytes,
      role: 'client', protocols: [`P-${id}`], connections: 1, nodeType: 'client',
    },
  }) as unknown as GraphNode;
const edge = (id: string, source: string, target: string): GraphEdge =>
  ({ id, source, target, label: '', data: {} }) as unknown as GraphEdge;
const link = (from: string, to: string, at: number): DeviceLink => ({ from, to, at, mac: 'aa', label: 'moved' });

describe('collapseDevices (#648)', () => {
  it('draws a device that moved once, on the address it moved to last, with its conversations', () => {
    const nodes = [node('10.0.0.5'), node('10.0.0.9'), node('10.0.0.12'), node('8.8.8.8')];
    const edges = [
      edge('a', '10.0.0.5', '8.8.8.8'),
      edge('b', '10.0.0.9', '8.8.8.8'),
      edge('c', '8.8.8.8', '10.0.0.12'),
      edge('self', '10.0.0.5', '10.0.0.9'),
    ];
    const links = [link('10.0.0.5', '10.0.0.9', 100), link('10.0.0.9', '10.0.0.12', 200)];
    const r = collapseDevices(nodes, edges, links);
    expect(r.merged).toBe(2);
    expect(r.nodes.map(n => n.id)).toEqual(['10.0.0.12', '8.8.8.8']);
    const kept = r.nodes[0];
    expect(kept.data.deviceAddresses).toEqual(['10.0.0.5', '10.0.0.9']);
    expect(kept.data.totalBytes).toBe(60);
    expect(kept.data.protocols).toEqual(expect.arrayContaining(['P-10.0.0.5', 'P-10.0.0.9', 'P-10.0.0.12']));
    // Every conversation now ends on the kept node; the one between its own addresses is gone.
    expect(r.edges.map(e => [e.id, e.source, e.target])).toEqual([
      ['a', '10.0.0.12', '8.8.8.8'],
      ['b', '10.0.0.12', '8.8.8.8'],
      ['c', '8.8.8.8', '10.0.0.12'],
    ]);
    expect(nodes[2].data.deviceAddresses).toBeUndefined(); // inputs unchanged
  });

  it('keeps the address it went back to', () => {
    const r = collapseDevices(
      [node('A'), node('B')],
      [],
      [link('A', 'B', 100), link('B', 'A', 300)],
    );
    expect(r.nodes.map(n => n.id)).toEqual(['A']);
    expect(r.nodes[0].data.deviceAddresses).toEqual(['B']);
  });

  it('leaves the graph alone when a move ends on an address that is filtered out', () => {
    const nodes = [node('A'), node('C')];
    const edges = [edge('e', 'A', 'C')];
    const r = collapseDevices(nodes, edges, [link('A', 'B', 100)]);
    expect(r.nodes).toBe(nodes);
    expect(r.edges).toBe(edges);
    expect(r.merged).toBe(0);
  });
});
