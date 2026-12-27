import { toMs } from '@/utils/formatters/time';
import type { DeviceType } from '@/types';
import type { GraphNode } from '@/features/network/types';
import type { NetworkDevice } from '@/features/networkDevices/networkDeviceService';
import type { NetworkSettings, NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import { presenceOf } from '@/features/monitor/utils/presence';

/** A device seen in an earlier capture but not the latest one, drawn faded on the timeline map. */
export interface TimelineGone {
  node: GraphNode;
  device: NetworkDevice;
  /** The capture it was last seen in. */
  lastSeen: NetworkSnapshot | null;
  /** Quiet or gone, by the network's inactivity rule: the same call the device and IP panels make. */
  presence: 'quiet' | 'gone';
}

/** The node id a gone device is drawn under: its own, so it can't collide with a live node's. */
export const goneNodeId = (mac: string) => `timeline-gone:${mac.toLowerCase()}`;

/**
 * The address a device used last, up to capture `upTo` (1-based, the network's order): the one held
 * then, else the latest one it had begun by then. With no `upTo`, the latest one of all.
 */
export function lastAddress(device: NetworkDevice, upTo = Infinity): string | null {
  let best: NetworkDevice['addresses'][number] | null = null;
  for (const a of device.addresses) {
    if (a.firstSnapshot > upTo) continue;
    const end = Math.min(a.lastSnapshot, upTo);
    if (!best || end >= Math.min(best.lastSnapshot, upTo)) best = a;
  }
  return best?.ip ?? null;
}

/** A span of the network's captures, as 0-based indexes into its ordered list, both included. */
export interface CaptureSpan {
  from: number;
  to: number;
}

/**
 * The network's devices that aren't in the latest capture (#510), each as a node to draw faded.
 * A device counts as still here when it was seen in the latest capture, when any of its MACs is on
 * the latest map, or when its last address is there with no MAC known (one capture can know a
 * device's MAC where another only saw its IP), so the map never draws one device twice.
 *
 * With a `span` (#367), the same over part of the timeline: the span's last capture stands in for
 * the latest, and only devices seen within the span count.
 *
 * @param ordered every capture of the network, oldest first
 * @param present every node of the span's last capture, drawn or past the map's cap
 */
export function timelineGone(
  devices: NetworkDevice[],
  ordered: NetworkSnapshot[],
  present: GraphNode[],
  settings?: NetworkSettings,
  span: CaptureSpan = { from: 0, to: ordered.length - 1 }
): TimelineGone[] {
  const inSpan = ordered.slice(span.from, span.to + 1);
  const latest = inSpan[inSpan.length - 1];
  if (!latest) return [];
  const macs = new Set(present.map(n => n.data.mac?.toLowerCase()).filter(Boolean));
  // An address only stands in for a device where the latest capture saw it without any MAC: when
  // another device's MAC holds it now, that's DHCP handing it on, and the old device is still gone.
  const ipsWithoutMac = new Set(
    present
      .filter(n => !n.data.mac)
      .map(n => n.data.ip)
      .filter(Boolean)
  );
  const out: TimelineGone[] = [];
  for (const device of devices) {
    if (device.seenInFileIds.includes(latest.fileId)) continue;
    const seen = new Set(device.seenInFileIds);
    // The last capture of the span it was in; none, and the span never saw it.
    let lastIndex = -1;
    for (let i = span.to; i >= span.from; i--) {
      if (seen.has(ordered[i].fileId)) {
        lastIndex = i;
        break;
      }
    }
    if (lastIndex < 0) continue;
    const lastSeen = ordered[lastIndex];
    const allMacs = (device.macs?.length ? device.macs : [device.mac]).map(m => m.toLowerCase());
    if (allMacs.some(m => macs.has(m))) continue;
    const ip = lastAddress(device, lastIndex + 1);
    if (ip && ipsWithoutMac.has(ip)) continue;
    // The inventory names a device by its address when it gave no name: that's not a hostname.
    const name = device.name && device.name !== ip ? device.name : undefined;
    out.push({
      device,
      lastSeen,
      presence: presenceOf(lastSeen, inSpan, settings),
      node: {
        id: goneNodeId(device.mac),
        label: name || ip || device.mac,
        data: {
          ip: ip ?? '',
          mac: device.mac,
          isL2: !ip,
          hostname: name,
          manufacturer: device.vendor ?? undefined,
          deviceType: (device.deviceType ?? undefined) as DeviceType | undefined,
          roleLabel: device.label ?? undefined,
          packetsSent: 0,
          packetsReceived: 0,
          bytesSent: 0,
          bytesReceived: 0,
          totalBytes: 0,
          role: 'unknown',
          protocols: [],
          connections: 0,
          nodeType: 'unknown',
          nodeTypeEvidence: {},
        },
      },
    });
  }
  // Most recently seen first: what left last is what someone is most likely to ask about.
  return out.sort((a, b) => (b.lastSeen?.snapshotOrder ?? 0) - (a.lastSeen?.snapshotOrder ?? 0));
}

/**
 * How long ago each faded device was last seen (#367), from 0 (in the capture just before the
 * span's last) to 1 (only in its first): by start time across the span, so irregular captures
 * fade by how far back they really were; by position when the captures carry no times.
 */
export function recencyFade(
  gone: TimelineGone[],
  ordered: NetworkSnapshot[],
  span: CaptureSpan = { from: 0, to: ordered.length - 1 }
): Map<string, number> {
  const out = new Map<string, number>();
  const first = ordered[span.from];
  const last = ordered[span.to];
  if (!first || !last) return out;
  const t0 = toMs(first.startTime);
  const t1 = toMs(last.startTime);
  const byTime = t0 != null && t1 != null && t1 > t0;
  // The newest a faded device can be is the capture before the span's last.
  const newest = span.to - 1;
  for (const g of gone) {
    if (!g.lastSeen) continue;
    const i = ordered.findIndex(s => s.id === g.lastSeen!.id);
    if (i < span.from) continue;
    let f: number;
    const t = toMs(g.lastSeen.startTime);
    if (byTime && t != null) {
      const tNewest = toMs(ordered[Math.max(newest, span.from)].startTime) ?? t1!;
      f = tNewest > t0! ? (tNewest - t) / (tNewest - t0!) : 0;
    } else {
      f = newest > span.from ? (newest - i) / (newest - span.from) : 0;
    }
    out.set(g.node.id, Math.min(1, Math.max(0, f)));
  }
  return out;
}

/**
 * The addresses a device held, oldest first, each with the captures it held it in, e.g.
 * "10.0.0.5, from capture 1 to 3" (not necessarily in every capture between). Snapshot numbers are 1-based positions in the network's order.
 */
export function addressHistory(device: NetworkDevice): { ip: string; captures: string }[] {
  return [...device.addresses]
    .sort((a, b) => a.firstSnapshot - b.firstSnapshot || a.lastSnapshot - b.lastSnapshot)
    .map(a => ({
      ip: a.ip,
      captures:
        a.firstSnapshot === a.lastSnapshot
          ? `capture ${a.firstSnapshot}`
          : `from capture ${a.firstSnapshot} to ${a.lastSnapshot}`,
    }));
}
