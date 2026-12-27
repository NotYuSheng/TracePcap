import { describe, expect, it } from 'vitest';
import type { GraphNode } from '@/features/network/types';
import type { NetworkDevice } from '@/features/networkDevices/networkDeviceService';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import { addressHistory, goneNodeId, lastAddress, recencyFade, timelineGone } from '../timelineMap';

const snap = (n: number): NetworkSnapshot =>
  ({
    id: `s${n}`,
    fileId: `f${n}`,
    fileName: `week${n}.pcap`,
    snapshotOrder: n,
    startTime: null,
  }) as NetworkSnapshot;
const ordered = [snap(1), snap(2), snap(3)];

const device = (
  mac: string,
  addresses: [string, number, number][],
  seen: number[],
  extra: Partial<NetworkDevice> = {}
) =>
  ({
    mac,
    macs: [mac],
    name: null,
    macKind: 'HARDWARE',
    addresses: addresses.map(([ip, firstSnapshot, lastSnapshot]) => ({
      ip,
      firstSnapshot,
      lastSnapshot,
    })),
    seenInFileIds: seen.map(n => `f${n}`),
    lastFileId: `f${seen[seen.length - 1]}`,
    flags: [],
    links: [],
    ...extra,
  }) as NetworkDevice;

const node = (ip: string, mac?: string): GraphNode => ({
  id: ip,
  label: ip,
  data: { ip, mac } as GraphNode['data'],
});

describe('timelineGone (#510)', () => {
  it('draws every device missing from the latest capture, on its last address, most recent first', () => {
    const devices = [
      device('aa:00:00:00:00:01', [['10.0.0.5', 1, 1]], [1], {
        name: 'old-printer',
        deviceType: 'PRINTER',
      }),
      device(
        'aa:00:00:00:00:02',
        [
          ['10.0.0.6', 1, 1],
          ['10.0.0.9', 2, 2],
        ],
        [1, 2]
      ),
      device('aa:00:00:00:00:03', [['10.0.0.7', 1, 3]], [1, 2, 3]),
    ];
    const gone = timelineGone(devices, ordered, [node('10.0.0.7', 'aa:00:00:00:00:03')]);
    expect(gone.map(g => g.device.mac)).toEqual(['aa:00:00:00:00:02', 'aa:00:00:00:00:01']);
    expect(gone[0].node).toMatchObject({
      id: goneNodeId('aa:00:00:00:00:02'),
      data: { ip: '10.0.0.9' },
    });
    expect(gone[0].lastSeen?.fileName).toBe('week2.pcap');
    expect(gone[1].node.label).toBe('old-printer');
  });

  it('calls each quiet or gone by the network rule, like the drift panels', () => {
    const devices = [
      device('aa:00:00:00:00:02', [['10.0.0.9', 2, 2]], [2]),
      device('aa:00:00:00:00:01', [['10.0.0.5', 1, 1]], [1]),
    ];
    const twoCaptures = {
      inactivityMode: 'SNAPSHOTS' as const,
      inactivityThreshold: 2,
      volumeSpikeRatio: 5,
      volumeSpikeMinBytes: 1,
    };
    const gone = timelineGone(devices, ordered, [], twoCaptures);
    expect(gone.map(g => g.presence)).toEqual(['quiet', 'gone']);
  });

  it('keeps a device that is on the latest map by MAC, or by an address seen with no MAC', () => {
    const devices = [
      device('aa:00:00:00:00:01', [['10.0.0.5', 1, 1]], [1]),
      device('aa:00:00:00:00:02', [['10.0.0.6', 1, 1]], [1]),
    ];
    const present = [node('10.0.0.50', 'aa:00:00:00:00:01'), node('10.0.0.6')];
    expect(timelineGone(devices, ordered, present)).toEqual([]);
  });

  it('still draws a device whose old address another device holds now (DHCP handed it on)', () => {
    const devices = [device('aa:00:00:00:00:01', [['10.0.0.5', 1, 2]], [1, 2])];
    const gone = timelineGone(devices, ordered, [node('10.0.0.5', 'bb:00:00:00:00:09')]);
    expect(gone).toHaveLength(1);
  });
});

describe('timelineGone over part of the timeline (#367)', () => {
  const devices = [
    device('aa:00:00:00:00:01', [['10.0.0.5', 1, 1]], [1], { lastFileId: 'f1' }),
    device(
      'aa:00:00:00:00:02',
      [
        ['10.0.0.6', 1, 1],
        ['10.0.0.9', 2, 3],
      ],
      [1, 2, 3],
      { lastFileId: 'f3' }
    ),
    device('aa:00:00:00:00:03', [['10.0.0.7', 3, 3]], [3], { lastFileId: 'f3' }),
  ];

  it('ends at the span’s last capture: what was there is live, what left before it is faded', () => {
    // Captures 1–2: device 2 is on the map (seen in capture 2), device 1 left after capture 1, and
    // device 3 hadn't arrived yet, so it isn't drawn at all.
    const gone = timelineGone(devices, ordered, [], undefined, { from: 0, to: 1 });
    expect(gone.map(g => g.device.mac)).toEqual(['aa:00:00:00:00:01']);
    expect(gone[0].lastSeen?.fileName).toBe('week1.pcap');
  });

  it('leaves out devices only seen before the span starts', () => {
    expect(timelineGone(devices, ordered, [], undefined, { from: 1, to: 2 })).toEqual([]);
  });

  it('draws a device on the address it had then, not the one it took later', () => {
    const d = devices[1];
    expect(lastAddress(d, 1)).toBe('10.0.0.6');
    expect(lastAddress(d, 3)).toBe('10.0.0.9');
    expect(lastAddress(d)).toBe('10.0.0.9');
  });
});

describe('addressHistory', () => {
  it('lists the addresses a device held, oldest first, with the captures', () => {
    const d = device(
      'aa:00:00:00:00:01',
      [
        ['10.0.0.9', 3, 3],
        ['10.0.0.5', 1, 2],
      ],
      [1, 2, 3]
    );
    expect(addressHistory(d)).toEqual([
      { ip: '10.0.0.5', captures: 'from capture 1 to 2' },
      { ip: '10.0.0.9', captures: 'capture 3' },
    ]);
  });
});

describe('recencyFade (#367)', () => {
  const at = (n: number, day: number): NetworkSnapshot => ({
    ...snap(n),
    startTime: new Date(Date.UTC(2024, 0, day)).toISOString(),
  });
  const devices = [
    device('aa:00:00:00:00:01', [['10.0.0.1', 1, 1]], [1]),
    device('aa:00:00:00:00:02', [['10.0.0.2', 2, 2]], [2]),
    device('aa:00:00:00:00:03', [['10.0.0.3', 3, 3]], [3]),
  ];
  const fade = (caps: NetworkSnapshot[], span?: { from: number; to: number }) => {
    const gone = timelineGone(devices, caps, [], undefined, span);
    return Object.fromEntries(
      [...recencyFade(gone, caps, span)].map(([id, f]) => [id.slice(-2), Math.round(f * 100) / 100])
    );
  };

  it('fades by how far back a device was last seen, by start time', () => {
    // Captures on days 1, 2, 3 and 30: the latest is weeks after the rest, but the one just before
    // it is still "most recent".
    expect(fade([at(1, 1), at(2, 2), at(3, 3), at(4, 30)])).toEqual({
      '01': 1,
      '02': 0.5,
      '03': 0,
    });
    // Uneven gaps count: day 1 and day 9 are far apart, day 9 and day 10 close.
    expect(fade([at(1, 1), at(2, 9), at(3, 10), at(4, 11)])).toEqual({
      '01': 1,
      '02': 0.11,
      '03': 0,
    });
  });

  it('goes by position when the captures carry no times, and within the span', () => {
    expect(fade([snap(1), snap(2), snap(3), snap(4)])).toEqual({ '01': 1, '02': 0.5, '03': 0 });
    // Captures 2 to 4: device 1 was never seen in it, device 2 is the oldest.
    expect(fade([snap(1), snap(2), snap(3), snap(4)], { from: 1, to: 3 })).toEqual({
      '02': 1,
      '03': 0,
    });
  });
});
