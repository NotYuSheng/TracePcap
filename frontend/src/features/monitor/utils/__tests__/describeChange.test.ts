import { describe, expect, it } from 'vitest';
import type { ChangeEvent } from '../../types/monitor.types';
import { changeSummary, describeEvent } from '../describeChange';

const event = (e: Partial<ChangeEvent>): ChangeEvent => ({
  id: 'e1',
  networkId: 'n1',
  fromSnapshotId: 's1',
  toSnapshotId: 's2',
  changeType: 'OS_CHANGED',
  entityType: 'DEVICE',
  entityKey: 'k',
  oldValue: null,
  newValue: null,
  severity: 'WARNING',
  detectedAt: '2026-01-01T00:00:00Z',
  reviewed: false,
  notes: null,
  ...e,
});

describe('infrastructure changes (#1463)', () => {
  it('describes a new spanning-tree root with the old and new bridge', () => {
    const text = describeEvent(
      event({
        changeType: 'STP_ROOT_CHANGED',
        entityType: 'INFRASTRUCTURE',
        entityKey: 'VLAN 10',
        oldValue: { root: '4096/0/00:1a:2b:00:00:01' },
        newValue: { root: '0/0/de:ad:be:ef:00:01' },
      })
    );
    expect(text).toContain('Spanning-tree root changed on VLAN 10');
    expect(text).toContain('was 4096/0/00:1a:2b:00:00:01, now 0/0/de:ad:be:ef:00:01');
  });

  it('names no VLAN for a spanning tree that is not per-VLAN', () => {
    const text = describeEvent(
      event({
        changeType: 'STP_ROOT_CHANGED',
        entityType: 'INFRASTRUCTURE',
        entityKey: 'spanning tree',
        oldValue: { root: 'a' },
        newValue: { root: 'b' },
      })
    );
    expect(text.startsWith('Spanning-tree root changed: was a, now b')).toBe(true);
  });

  it('describes a new router with its protocol and router ID', () => {
    const text = describeEvent(
      event({
        changeType: 'NEW_ROUTER',
        entityType: 'INFRASTRUCTURE',
        entityKey: '10.0.0.66',
        newValue: { protocol: 'OSPF', ip: '10.0.0.66', routerId: '6.6.6.6' },
      })
    );
    expect(text).toBe(
      "New router: 10.0.0.66 sends OSPF hellos as router 6.6.6.6, and the previous capture's hellos didn't include it"
    );
  });

  it('counts them in the summary', () => {
    expect(
      changeSummary([
        event({ changeType: 'NEW_ROUTER', entityType: 'INFRASTRUCTURE' }),
        event({ changeType: 'NEW_ROUTER', entityType: 'INFRASTRUCTURE' }),
        event({ changeType: 'STP_ROOT_CHANGED', entityType: 'INFRASTRUCTURE' }),
      ])
    ).toBe('2 new routers · 1 spanning-tree root change');
  });
});
