import { Spinner } from '@components/common/Spinner/Spinner';
import { absentBadge, describeRule, presenceOf } from '@/features/monitor/utils/presence';
import type { NetworkSettings } from '@/features/monitor/types/monitor.types';
import { useState, useEffect, type CSSProperties } from 'react';
import { Button } from '@/components/ui/button';
import { apiClient } from '@/services/api/client';
import type { NetworkSnapshot, AbsentEntity } from '@/features/monitor/types/monitor.types';
import { HostDetailModal } from '@components/common/EntityDetailModal/HostDetailModal';
import { Pagination } from '@components/common/Pagination/Pagination';
import { Input } from '@/components/ui/input';
import { InfoIcon } from 'lucide-react';

/** Deterministic hue (0–360) from any string. */
function stringHue(s: string): number {
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) & 0xffffffff;
  return Math.abs(h) % 360;
}

/** Muted badge style derived from string — works in light and dark mode. */
function hashBadgeStyle(s: string): CSSProperties {
  const hue = stringHue(s);
  return {
    '--badge-hue': hue,
    background: `hsl(${hue}, 40%, 88%)`,
    color: `hsl(${hue}, 50%, 28%)`,
    border: `1px solid hsl(${hue}, 35%, 72%)`,
  } as CSSProperties;
}

interface DeviceDriftPanelProps {
  snapshots: NetworkSnapshot[];
  /** The network's inactivity rule (#488); defaults to today's behaviour. */
  settings?: NetworkSettings;
}

interface HostClassification {
  mac: string | null;
  ip: string | null;
}

type SelectedMac = {
  mac: string;
  fileId: string;
  isActive: boolean;
  lastSeenTime?: string | null;
} | null;

export const DeviceDriftPanel = ({ snapshots, settings }: DeviceDriftPanelProps) => {
  const [selectedAbsent, setSelectedAbsent] = useState<AbsentEntity | null>(null);
  const [selectedMac, setSelectedMac] = useState<SelectedMac>(null);
  // Each capture's MAC → address, from its host classifications: which host a device is, so its
  // card opens on that host rather than on another the same (router) MAC appeared on.
  const [ipByMac, setIpByMac] = useState<Map<string, Map<string, string>>>(new Map());
  const [activeMacs, setActiveMacs] = useState<string[]>([]);
  const [absentMacs, setAbsentMacs] = useState<AbsentEntity[]>([]);
  const [loading, setLoading] = useState(false);
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const BADGE_PAGE_SIZE = 50;

  const sorted = [...snapshots].sort((a, b) => a.snapshotOrder - b.snapshotOrder);
  const latestSnap = sorted[sorted.length - 1];
  const latestFileId = latestSnap?.fileId ?? '';
  const latestStartTime = (latestSnap?.startTime as unknown as string | null) ?? null;

  // Discover which MACs appear across the network's snapshots: those present in the latest
  // snapshot are "active", the rest are "absent" (kept with their last-seen snapshot). The
  // per-snapshot IP/device/role/conflict detail is rendered by EntityDetailModal on click.
  useEffect(() => {
    if (sorted.length === 0) return;
    setLoading(true);
    Promise.all(
      sorted.map(snap =>
        apiClient
          .get<HostClassification[]>(`/files/${snap.fileId}/host-classifications`)
          .then(r => ({
            snap,
            macs: r.data.map(h => h.mac).filter((m): m is string => !!m),
            ips: new Map<string, string>(
              r.data.filter(h => h.mac && h.ip).map(h => [h.mac!, h.ip as string])
            ),
          }))
          .catch(() => ({ snap, macs: [] as string[], ips: new Map<string, string>() }))
      )
    ).then(results => {
      const latestMacs = new Set(results[results.length - 1]?.macs ?? []);
      const lastSeen = new Map<string, NetworkSnapshot>();
      for (const { snap, macs } of results) {
        for (const mac of macs) lastSeen.set(mac, snap);
      }

      const active = Array.from(latestMacs).sort();
      const absent: AbsentEntity[] = [];
      for (const [mac, snap] of lastSeen.entries()) {
        if (!latestMacs.has(mac)) {
          absent.push({
            key: mac,
            type: 'DEVICE',
            lastSeenFileName: snap.fileName,
            lastSeenStartTime: snap.startTime,
            lastSeenFileId: snap.fileId,
            presence: presenceOf(snap, sorted, settings),
          });
        }
      }
      absent.sort((a, b) => a.key.localeCompare(b.key));

      setIpByMac(new Map(results.map(r => [r.snap.fileId, r.ips])));
      setActiveMacs(active);
      setAbsentMacs(absent);
      setLoading(false);
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [snapshots.map(s => s.id).join(','), settings?.inactivityMode, settings?.inactivityThreshold]);

  if (loading) {
    return (
      <div className="text-muted-foreground text-sm text-center py-4">
        <Spinner animation="border" size="sm" className="mr-2" />
        Loading…
      </div>
    );
  }

  if (activeMacs.length + absentMacs.length === 0) {
    return (
      <div className="text-muted-foreground text-sm text-center py-4">
        No devices found. Add at least one snapshot.
      </div>
    );
  }

  const q = search.trim().toLowerCase();
  const visibleActive = q ? activeMacs.filter(mac => mac.toLowerCase().includes(q)) : activeMacs;
  const visibleAbsent = q ? absentMacs.filter(e => e.key.toLowerCase().includes(q)) : absentMacs;

  // One paginated stream over active-then-absent badges, so a large device set doesn't render
  // hundreds of badges at once. Clamp in render so the search shrinking the list can't strand us.
  const combined: Array<{ active: true; mac: string } | { active: false; entity: AbsentEntity }> = [
    ...visibleActive.map(mac => ({ active: true as const, mac })),
    ...visibleAbsent.map(entity => ({ active: false as const, entity })),
  ];
  const totalPages = Math.ceil(combined.length / BADGE_PAGE_SIZE);
  const currentPage = Math.min(page, Math.max(1, totalPages));
  const pageItems = combined.slice(
    (currentPage - 1) * BADGE_PAGE_SIZE,
    currentPage * BADGE_PAGE_SIZE
  );

  return (
    <>
      <div className="mb-4">
        <Input
          type="search"
          className="h-8 text-sm"
          placeholder="Search MAC addresses…"
          value={search}
          onChange={e => {
            setSearch(e.target.value);
            setPage(1);
          }}
        />
      </div>
      <div className="flex flex-wrap gap-2">
        {pageItems.map(item =>
          item.active ? (
            <Button
              variant="secondary"
              key={item.mac}
              type="button"
              size="sm"
              className="border-0 py-0 px-1"
              style={{ fontSize: '0.75em', ...hashBadgeStyle(item.mac) }}
              onClick={() =>
                setSelectedMac({
                  mac: item.mac,
                  fileId: latestFileId,
                  isActive: true,
                  lastSeenTime: latestStartTime,
                })
              }
              title="View device history"
            >
              {item.mac}
            </Button>
          ) : (
            <Button
              variant="secondary"
              key={item.entity.key}
              type="button"
              size="sm"
              className={absentBadge(item.entity).className}
              style={{ ...hashBadgeStyle(item.entity.key), ...absentBadge(item.entity).style }}
              onClick={() => setSelectedAbsent(item.entity)}
              title={absentBadge(item.entity).title}
            >
              {item.entity.key}
            </Button>
          )
        )}
      </div>
      {totalPages > 1 && (
        <Pagination
          currentPage={currentPage}
          totalPages={totalPages}
          totalItems={combined.length}
          pageSize={BADGE_PAGE_SIZE}
          onPageChange={setPage}
          showPageSizeSelector={false}
          compact
        />
      )}
      {absentMacs.length > 0 && (
        <small className="text-muted-foreground block mt-2">
          <InfoIcon className="mr-1" aria-hidden="true" />
          Struck-through devices are {describeRule(settings)}; dashed ones are quiet (not in the
          latest capture, but still within this network's rule). Click for details.
        </small>
      )}

      {selectedAbsent && (
        // Gone: the host card from the capture it was last seen in.
        <HostDetailModal
          mac={selectedAbsent.key}
          ip={ipByMac.get(selectedAbsent.lastSeenFileId ?? '')?.get(selectedAbsent.key)}
          fileId={selectedAbsent.lastSeenFileId ?? ''}
          monitor={{
            isActive: false,
            lastSeenTime: selectedAbsent.lastSeenStartTime,
            lastSeenFileName: selectedAbsent.lastSeenFileName,
            snapshots,
          }}
          onClose={() => setSelectedAbsent(null)}
        />
      )}
      {selectedMac && (
        <HostDetailModal
          mac={selectedMac.mac}
          ip={ipByMac.get(selectedMac.fileId)?.get(selectedMac.mac)}
          fileId={selectedMac.fileId}
          monitor={{
            isActive: selectedMac.isActive,
            lastSeenTime: selectedMac.lastSeenTime,
            snapshots,
          }}
          onClose={() => setSelectedMac(null)}
        />
      )}
    </>
  );
};
