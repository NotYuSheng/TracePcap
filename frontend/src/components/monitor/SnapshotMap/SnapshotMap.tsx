import { useEffect, useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Spinner } from '@components/common/Spinner/Spinner';
import { Check } from '@components/common/Check';
import { InfoHint } from '@components/common/InfoHint';
import { useStore } from '@/store';
import { NetworkGraph } from '@/components/network/NetworkGraph';
import type { GraphLayoutType, GraphNode } from '@/features/network/types';
import { useNetworkData } from '@/features/network/hooks/useNetworkData';
import { useMapPlayback } from '@/features/network/hooks/useMapPlayback';
import { EntityDetailModal, graphNodeEntity } from '@components/common/EntityDetailModal';
import { buildHighlightMap } from '@/features/monitor/utils/changeHighlights';
import type {
  ChangeEvent,
  NetworkSettings,
  NetworkSnapshot,
} from '@/features/monitor/types/monitor.types';
import { isPrivateIp } from '@/utils/ipClassification';
import {
  networkDeviceService,
  type NetworkDevice,
} from '@/features/networkDevices/networkDeviceService';
import {
  addressHistory,
  recencyFade,
  timelineGone,
  type CaptureSpan,
  type TimelineGone,
} from '@/features/monitor/utils/timelineMap';
import './SnapshotMap.css';

interface SnapshotMapProps {
  networkId: string;
  snapshot: NetworkSnapshot;
  changeEvents: ChangeEvent[];
  /** The capture before, to list the devices that left since (they aren't in this one to draw). */
  previous?: NetworkSnapshot | null;
  /** The graph's height in pixels. */
  height?: number;
  /** The play bar under the graph (time window or packet replay); traffic dots move either way. */
  controls?: boolean;
  /**
   * The whole timeline (#510): every capture of the network, oldest first, with `snapshot` the
   * latest. The map then draws, faded, every device seen in an earlier capture and not this one
   * (instead of only those gone since `previous`), and a device's details list each address it held.
   */
  timeline?: NetworkSnapshot[];
  /** The network's inactivity rule, to call each device not in the latest capture quiet or gone. */
  settings?: NetworkSettings;
  /**
   * Part of the timeline (#367), as indexes into `timeline`: `snapshot` is then its last capture,
   * and only devices seen within it are drawn. The whole timeline when absent.
   */
  span?: CaptureSpan;
}

/** Every device of the network across its captures, for the timeline map; empty until asked for. */
function useNetworkDevices(networkId: string, enabled: boolean) {
  const [devices, setDevices] = useState<NetworkDevice[]>([]);
  const [loading, setLoading] = useState(false);
  useEffect(() => {
    if (!enabled) return;
    let alive = true;
    setLoading(true);
    (async () => {
      const all: NetworkDevice[] = [];
      for (let page = 1; ; page++) {
        const r = await networkDeviceService.list(networkId, { page, pageSize: 200 });
        all.push(...r.data);
        if (page >= r.totalPages) break;
      }
      return all;
    })()
      .then(all => alive && setDevices(all))
      .catch(() => alive && setDevices([]))
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
  }, [networkId, enabled]);
  return { devices, loading };
}

/**
 * One capture of a monitored network, as its network map: the changes that capture brought are
 * highlighted in their severity colour, and devices that left since the capture before are listed
 * under it (they aren't in this capture to draw). Click a device for its details.
 */
export function SnapshotMap({
  networkId,
  snapshot,
  changeEvents,
  previous = null,
  height = 420,
  controls = true,
  timeline,
  settings,
  span,
}: SnapshotMapProps) {
  const navigate = useNavigate();
  const [layoutType, setLayoutType] = useState<GraphLayoutType>('grouped');
  const [selected, setSelected] = useState<GraphNode | null>(null);
  // Draw the devices that left since the capture before, faded, where they were.
  const [ghosts, setGhosts] = useState(false);
  // The gone device being hovered in the list: drawn and ringed on the map.
  const [hoverGone, setHoverGone] = useState<string | null>(null);
  // In this network, so its own detection rules' matches show too (#925 phase 3).
  const { nodes, edges, loading, hiddenNodesList } = useNetworkData(
    snapshot.fileId,
    undefined,
    undefined,
    networkId
  );

  const playback = useMapPlayback(snapshot.fileId, nodes, edges, { controls });
  // The capture before, to find the local devices this one no longer has (the backend records no
  // removal events). Its nodes are what the faded "gone" devices are drawn from.
  const before = useNetworkData(
    timeline ? '' : (previous?.fileId ?? ''),
    undefined,
    undefined,
    networkId
  );
  const inventory = useNetworkDevices(networkId, !!timeline);
  const byMac = useMemo(() => {
    const m = new Map<string, NetworkDevice>();
    for (const d of inventory.devices)
      for (const mac of d.macs?.length ? d.macs : [d.mac]) m.set(mac.toLowerCase(), d);
    return m;
  }, [inventory.devices]);
  // Whole timeline: every device seen before and not in this capture, from the network's inventory.
  const timelineGoneList = useMemo<TimelineGone[]>(
    () =>
      timeline
        ? timelineGone(inventory.devices, timeline, [...nodes, ...hiddenNodesList], settings, span)
        : [],
    [timeline, inventory.devices, nodes, hiddenNodesList, settings, span]
  );
  const goneNodes = useMemo(() => {
    if (timeline) return timelineGoneList.map(g => g.node);
    if (!previous) return [];
    // Still here if either its MAC or its address still is: one capture can know a device's MAC
    // where the other only saw its IP, and a device that only changed address hasn't left.
    // Every device of both captures, not just the ones drawn: the map shows at most 50, and a device
    // past that cap is hidden, not gone.
    const all = [...nodes, ...hiddenNodesList];
    const macs = new Set(all.map(n => n.data.mac).filter(Boolean));
    const ips = new Set(all.map(n => n.data.ip).filter(Boolean));
    const ids = new Set(all.map(n => n.id));
    return [...before.nodes, ...before.hiddenNodesList].filter(
      n =>
        (n.data.isL2 || isPrivateIp(n.data.ip)) &&
        !(n.data.mac && macs.has(n.data.mac)) &&
        !(n.data.ip && ips.has(n.data.ip)) &&
        !ids.has(n.id)
    );
  }, [
    timeline,
    timelineGoneList,
    previous,
    before.nodes,
    before.hiddenNodesList,
    nodes,
    hiddenNodesList,
  ]);
  // On the timeline map the gone devices are the point, so they're always drawn.
  const drawn = useMemo(
    () => (ghosts || timeline ? goneNodes : goneNodes.filter(n => n.id === hoverGone)),
    [ghosts, timeline, goneNodes, hoverGone]
  );
  const shownNodes = useMemo(() => (drawn.length ? [...nodes, ...drawn] : nodes), [nodes, drawn]);
  // The timeline map fades each device by how long ago it was seen (#367), if the user keeps that on.
  const fadeByAge = useStore(st => st.timelineFadeByAge);
  const setFadeByAge = useStore(st => st.setTimelineFadeByAge);
  const faintLevels = useMemo(() => {
    if (!timeline || !fadeByAge) return undefined;
    // Last seen just before: half faded; seen only at the span's start: about a fifth left.
    const levels = new Map<string, number>();
    for (const [id, f] of recencyFade(timelineGoneList, timeline, span))
      levels.set(id, 0.5 + 0.4 * f);
    return levels;
  }, [timeline, fadeByAge, timelineGoneList, span]);
  // Faded through the time axis's "not seen" styling, merged with whatever the play bar is showing.
  const activeInWindow = useMemo(() => {
    if (drawn.length === 0) return playback.activeInWindow;
    const already =
      playback.activeInWindow && 'faintNodeIds' in playback.activeInWindow
        ? playback.activeInWindow.faintNodeIds
        : undefined;
    const faint = new Set([...(already ?? []), ...drawn.map(n => n.id)]);
    if (playback.activeInWindow)
      return { ...playback.activeInWindow, faintNodeIds: faint, faintLevels };
    return {
      nodeIds: new Set(shownNodes.map(n => n.id)),
      edgeIds: new Set(edges.map(e => e.id)),
      faintNodeIds: faint,
      faintLevels,
    };
  }, [drawn, playback.activeInWindow, shownNodes, edges, faintLevels]);
  const changeHighlights = useMemo(
    () => buildHighlightMap(changeEvents, snapshot.id),
    [changeEvents, snapshot.id]
  );
  const hovered = goneNodes.find(n => n.id === hoverGone);
  // What the faded devices are missing from: the latest capture, or the span's last one.
  const notIn =
    !timeline || !span || span.to >= timeline.length - 1 ? 'the latest capture' : snapshot.fileName;
  const highlighted = useMemo(() => {
    if (!hovered) return changeHighlights;
    const m = new Map(changeHighlights);
    m.set(hovered.label ?? hovered.data.ip, {
      color: '#5925dc',
      label: timeline ? `Not in ${notIn}` : 'Gone since the capture before',
    });
    return m;
  }, [changeHighlights, hovered, timeline, notIn]);
  const legend = useMemo(() => {
    const seen = new Map<string, string>();
    for (const h of highlighted.values()) if (!seen.has(h.label)) seen.set(h.label, h.color);
    return [...seen.entries()];
  }, [highlighted]);
  const gone = goneNodes;
  const goneById = useMemo(
    () => new Map(timelineGoneList.map(g => [g.node.id, g])),
    [timelineGoneList]
  );
  const selectedGone = selected ? goneById.get(selected.id) : undefined;
  // A live device's inventory entry, for the addresses it held before this one.
  const selectedDevice =
    timeline && selected?.data.mac ? byMac.get(selected.data.mac.toLowerCase()) : undefined;

  return (
    <div className="snapshot-map">
      <div className="snapshot-map-graph" style={{ height }}>
        {loading || inventory.loading ? (
          <div className="snapshot-map-loading h-full flex items-center justify-center text-(--tp-text-muted) text-[0.85rem]">
            <Spinner animation="border" size="sm" className="mr-2" />
            Loading the map…
          </div>
        ) : (
          <NetworkGraph
            key={snapshot.id}
            nodes={shownNodes}
            edges={edges}
            highlightedNodes={highlighted}
            layoutType={layoutType}
            onLayoutChange={setLayoutType}
            onNodeClick={setSelected}
            {...playback}
            activeInWindow={activeInWindow}
          />
        )}
      </div>
      {(legend.length > 0 || gone.length > 0) && (
        <div className="snapshot-map-legend">
          {legend.map(([label, color]) => (
            <span key={label}>
              <span
                className="snapshot-map-dot"
                style={{ borderColor: color }}
                aria-hidden="true"
              />
              {label}
            </span>
          ))}
          {gone.length > 0 && (
            <span>
              <span className="snapshot-map-dot snapshot-map-dot-gone" aria-hidden="true" />
              {gone.length.toLocaleString()} {gone.length === 1 ? 'device' : 'devices'}{' '}
              {timeline ? `seen earlier, not in ${notIn}` : 'gone since the capture before'}
            </span>
          )}
          {gone.length > 0 && timeline && (
            <span className="snapshot-map-age">
              <Check
                id={`fade-by-age-${snapshot.id}`}
                type="switch"
                label="Fade by how long ago"
                checked={fadeByAge}
                onChange={e => setFadeByAge(e.target.checked)}
              />
              {fadeByAge && (
                <span className="snapshot-map-age-key" data-testid="fade-key">
                  <span className="text-(--tp-text-muted)">last seen recently</span>
                  <span className="snapshot-map-age-bar" aria-hidden="true" />
                  <span className="text-(--tp-text-muted)">long ago</span>
                </span>
              )}
              <InfoHint
                id={`fade-by-age-help-${snapshot.id}`}
                title="Fading by how long ago"
                kind="How it works"
                source="the captures' start times"
                docs="features/network-monitor"
                label="About fading by how long ago"
              >
                A device not in the last capture is drawn faded. With this on, the longer ago it was
                last seen, the fainter it is: one seen just before the last capture is half faded,
                one seen only at the start of the range is almost gone. It goes by the captures'
                start times, so a long gap between captures counts as long. Off, every one of them
                is equally faint. The choice is kept in this browser.
              </InfoHint>
            </span>
          )}
          {gone.length > 0 && !timeline && (
            <Check
              id={`ghosts-${snapshot.id}`}
              type="switch"
              className="snapshot-map-ghosts"
              label="Show them on the map, faded"
              checked={ghosts}
              onChange={e => setGhosts(e.target.checked)}
            />
          )}
        </div>
      )}
      {gone.length > 0 && (
        <ul
          className="snapshot-map-gone"
          aria-label={
            timeline
              ? `Devices seen earlier, not in ${notIn}`
              : 'Devices gone since the capture before'
          }
        >
          {gone.map(g => (
            <li key={g.id}>
              <button
                type="button"
                className={`snapshot-map-gone-item${hoverGone === g.id ? ' active' : ''}`}
                aria-label={`Point out ${g.data.ip}${g.data.mac ? ` (${g.data.mac})` : ''} on the map`}
                onMouseEnter={() => setHoverGone(g.id)}
                onMouseLeave={() => setHoverGone(h => (h === g.id ? null : h))}
                onFocus={() => setHoverGone(g.id)}
                onBlur={() => setHoverGone(h => (h === g.id ? null : h))}
                onClick={timeline ? () => setSelected(g) : undefined}
              >
                {timeline && g.data.hostname && <span>{g.data.hostname}</span>}
                <span className="font-mono">{g.data.ip}</span>
                {g.data.mac && (
                  <span className="snapshot-map-gone-mac text-(--tp-text-muted) font-mono">
                    {g.data.mac}
                  </span>
                )}
                {timeline && goneById.get(g.id)?.lastSeen && (
                  <span className="text-(--tp-text-muted)">
                    {goneById.get(g.id)!.presence === 'quiet' ? 'quiet' : 'gone'}, last seen{' '}
                    {goneById.get(g.id)!.lastSeen!.fileName}
                  </span>
                )}
              </button>
            </li>
          ))}
        </ul>
      )}
      {selectedGone && (
        <EntityDetailModal
          entityType="DEVICE"
          entityKey={selectedGone.device.mac}
          displayName={selectedGone.node.label}
          fileId={selectedGone.lastSeen?.fileId ?? snapshot.fileId}
          snapshots={timeline}
          isActive={false}
          lastSeenTime={selectedGone.lastSeen?.startTime ?? null}
          lastSeenFileName={selectedGone.lastSeen?.fileName ?? null}
          badge={<AddressesHeld device={selectedGone.device} />}
          onClose={() => setSelected(null)}
        />
      )}
      {selected && !selectedGone && (
        <EntityDetailModal
          {...graphNodeEntity(selected)}
          fileId={snapshot.fileId}
          graphNode={selected}
          graphEdges={edges}
          onNavigate={navigate}
          changeHighlight={
            highlighted.get(selected.label ?? '') ??
            highlighted.get(selected.data.ip ?? '') ??
            highlighted.get(selected.data.mac ?? '')
          }
          snapshots={timeline}
          badge={selectedDevice && <AddressesHeld device={selectedDevice} min={2} />}
          onClose={() => setSelected(null)}
        />
      )}
    </div>
  );
}

/**
 * The addresses one device held over the timeline, with the captures it held each in: a DHCP client
 * is one node on the map, and this is where its other addresses show (#510).
 */
function AddressesHeld({ device, min = 1 }: { device: NetworkDevice; min?: number }) {
  const held = addressHistory(device);
  if (held.length < min) return null;
  return (
    <div className="w-full mt-1 text-xs text-muted-foreground" data-testid="addresses-held">
      <span className="font-semibold text-foreground">
        {held.length === 1 ? 'Address' : `${held.length} addresses over the timeline`}:
      </span>{' '}
      {held.map((a, i) => (
        <span key={a.ip}>
          {i > 0 && ' · '}
          <span className="font-mono">{a.ip}</span> ({a.captures})
        </span>
      ))}
    </div>
  );
}
