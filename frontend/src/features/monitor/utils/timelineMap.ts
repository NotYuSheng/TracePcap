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

/** The address a device used last: the one with the latest last snapshot. */
export function lastAddress(device: NetworkDevice): string | null {
  let best: NetworkDevice['addresses'][number] | null = null;
  for (const a of device.addresses) if (!best || a.lastSnapshot >= best.lastSnapshot) best = a;
  return best?.ip ?? null;
}

/**
 * The network's devices that aren't in the latest capture (#510), each as a node to draw faded.
 * A device counts as still here when it was seen in the latest capture, when any of its MACs is on
 * the latest map, or when its last address is there with no MAC known (one capture can know a
 * device's MAC where another only saw its IP), so the map never draws one device twice.
 *
 * @param ordered the network's captures, oldest first
 * @param present every node of the latest capture, drawn or past the map's cap
 */
export function timelineGone(
  devices: NetworkDevice[],
  ordered: NetworkSnapshot[],
  present: GraphNode[],
  settings?: NetworkSettings
): TimelineGone[] {
  const latest = ordered[ordered.length - 1];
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
  const byFile = new Map(ordered.map(s => [s.fileId, s]));
  const out: TimelineGone[] = [];
  for (const device of devices) {
    if (device.seenInFileIds.includes(latest.fileId)) continue;
    const allMacs = (device.macs?.length ? device.macs : [device.mac]).map(m => m.toLowerCase());
    if (allMacs.some(m => macs.has(m))) continue;
    const ip = lastAddress(device);
    if (ip && ipsWithoutMac.has(ip)) continue;
    const lastFileId = device.lastFileId ?? device.seenInFileIds[device.seenInFileIds.length - 1];
    const lastSeen = (lastFileId && byFile.get(lastFileId)) || null;
    // The inventory names a device by its address when it gave no name: that's not a hostname.
    const name = device.name && device.name !== ip ? device.name : undefined;
    out.push({
      device,
      lastSeen,
      presence: lastSeen ? presenceOf(lastSeen, ordered, settings) : 'gone',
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
