import { Spinner } from '@components/common/Spinner/Spinner';
import { absentBadge, describeRule, presenceOf } from '@/features/monitor/utils/presence';
import type { NetworkSettings } from '@/features/monitor/types/monitor.types';
import { useState, useEffect, type CSSProperties } from 'react';
import { Button, buttonVariants } from '@/components/ui/button';
import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';
import type { NetworkSnapshot, AbsentEntity } from '@/features/monitor/types/monitor.types';
import type { SubnetDefinition } from '@/features/subnets/types/subnet.types';
import {
  networkAddressService,
  type AddressEntry,
} from '@/features/networkAddress/networkAddressService';
import { customPrivateRangeService } from '@/features/cluster/services/customPrivateRangeService';
import type {
  CustomPrivateRange,
  IpClassification,
} from '@/features/cluster/types/customPrivateRange.types';
import { isPrivateIp, ipInCidr, compareIps } from '@/utils/ipClassification';
import { HostDetailModal } from '@components/common/EntityDetailModal/HostDetailModal';
import { Pagination } from '@components/common/Pagination/Pagination';
import { badgeVariants } from '@/components/ui/badge';
import { cn } from '@/lib/utils';
import { Input } from '@/components/ui/input';
import { NativeSelect } from '@/components/ui/native-select';
import {
  GlobeIcon,
  HouseIcon,
  InfoIcon,
  NetworkIcon,
  SlidersHorizontalIcon,
  Trash2Icon,
} from 'lucide-react';
import { Icon } from '@components/common/Icon';
import { EscapableOverlayTrigger } from '@components/common/EscapableOverlayTrigger';
import { InfoPopover } from '@components/common/InfoPopover';

interface IpDriftPanelProps {
  /** The network: its ranges (own entries layered on the default, #915 phase 4) sort internal/external. */
  networkId?: string;
  snapshots: NetworkSnapshot[];
  /** The network's inactivity rule (#488); defaults to today's behaviour. */
  settings?: NetworkSettings;
  subnets?: SubnetDefinition[];
}

type SelectedIp = {
  ip: string;
  fileId: string;
  isActive: boolean;
  lastSeenTime?: string | null;
} | null;

type EntityGroup = {
  active: string[];
  absent: AbsentEntity[];
};

const CLASSIFICATION_HINT =
  'Addresses are sorted automatically by their range (RFC1918 private vs. public). ' +
  'To override this — force a public address to be treated as internal, or a private ' +
  'address as external — add the IP or CIDR under “Classification overrides” below.';

function ClassificationInfo() {
  return (
    <EscapableOverlayTrigger
      trigger="click"
      placement="bottom"
      overlay={
        <InfoPopover id="ip-classification-info" kind="How it works" title="Internal or external">
          {CLASSIFICATION_HINT}
        </InfoPopover>
      }
    >
      <button
        type="button"
        className="ml-1 inline-flex items-center border-0 bg-transparent p-0 align-middle text-muted-foreground"
        aria-label="How addresses are sorted"
      >
        <InfoIcon style={{ fontSize: '0.75em' }} aria-hidden="true" />
      </button>
    </EscapableOverlayTrigger>
  );
}

function stringHue(s: string): number {
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) & 0xffffffff;
  return Math.abs(h) % 360;
}

function hashBadgeStyle(s: string): CSSProperties {
  const hue = stringHue(s);
  return {
    '--badge-hue': hue,
    background: `hsl(${hue}, 40%, 88%)`,
    color: `hsl(${hue}, 50%, 28%)`,
    border: `1px solid hsl(${hue}, 35%, 72%)`,
  } as CSSProperties;
}

const BADGE_GROUP_PAGE_SIZE = 50;

function IpBadgeGroup({
  items,
  absentItems,
  onAbsentClick,
  onActiveClick,
}: {
  items: string[];
  absentItems: AbsentEntity[];
  onAbsentClick: (e: AbsentEntity) => void;
  onActiveClick: (ip: string) => void;
}) {
  const [page, setPage] = useState(1);
  // Reset to page 1 when the filtered set changes (e.g. the parent's search box) so a
  // cleared/narrowed search can't leave us on a now-out-of-range page.
  useEffect(() => {
    setPage(1);
  }, [items.length, absentItems.length]);
  if (items.length === 0 && absentItems.length === 0) return null;

  // Paginate active-then-absent badges so a large group can't render hundreds at once.
  const combined: Array<{ active: true; ip: string } | { active: false; entity: AbsentEntity }> = [
    ...items.map(ip => ({ active: true as const, ip })),
    ...absentItems.map(entity => ({ active: false as const, entity })),
  ];
  const totalPages = Math.ceil(combined.length / BADGE_GROUP_PAGE_SIZE);
  const currentPage = Math.min(page, Math.max(1, totalPages));
  const pageItems = combined.slice(
    (currentPage - 1) * BADGE_GROUP_PAGE_SIZE,
    currentPage * BADGE_GROUP_PAGE_SIZE
  );

  return (
    <>
      <div className="flex flex-wrap gap-2">
        {pageItems.map(item =>
          item.active ? (
            <Button
              variant="secondary"
              key={item.ip}
              type="button"
              size="sm"
              className="border-0 py-0 px-1"
              style={{ fontSize: '0.75em', ...hashBadgeStyle(item.ip) }}
              onClick={() => onActiveClick(item.ip)}
              title="Click for details & notes"
            >
              {item.ip}
            </Button>
          ) : (
            <Button
              variant="secondary"
              key={item.entity.key}
              type="button"
              size="sm"
              className={absentBadge(item.entity).className}
              style={{ ...hashBadgeStyle(item.entity.key), ...absentBadge(item.entity).style }}
              onClick={() => onAbsentClick(item.entity)}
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
          pageSize={BADGE_GROUP_PAGE_SIZE}
          onPageChange={setPage}
          showPageSizeSelector={false}
          compact
        />
      )}
    </>
  );
}

/** A network's range entry as the drift panel's range shape, keeping where it comes from. */
function toRange(e: AddressEntry): ScopedRange {
  return {
    id: e.id,
    cidr: e.cidr,
    classification: e.classification ?? 'PRIVATE',
    scope: e.scope,
    overridesDefault: e.overridesDefault,
  };
}

type ScopedRange = CustomPrivateRange & {
  scope?: 'default' | 'network';
  overridesDefault?: boolean;
};

function PrivateOverridesSection({
  networkId,
  customRanges,
  onSaved,
  onDeleted,
  onChanged,
}: {
  networkId?: string;
  customRanges: ScopedRange[];
  onSaved: (r: CustomPrivateRange) => void;
  onDeleted: (id: number) => void;
  onChanged: () => void;
}) {
  const [open, setOpen] = useState(false);
  const [cidr, setCidr] = useState('');
  const [classification, setClassification] = useState<IpClassification>('PRIVATE');
  const [adding, setAdding] = useState(false);
  const [addError, setAddError] = useState<string | null>(null);

  const handleAdd = async () => {
    const trimmed = cidr.trim();
    if (!trimmed) return;
    setAdding(true);
    setAddError(null);
    try {
      if (networkId) {
        // In a network, this network's own entry (#915 phase 4); defaults are set in the System console.
        await networkAddressService.put(networkId, 'custom-private-ranges', {
          cidr: trimmed,
          classification,
        });
        onChanged();
      } else {
        onSaved(await customPrivateRangeService.create(trimmed, classification));
      }
      setCidr('');
      setClassification('PRIVATE');
    } catch (e: unknown) {
      const msg = (e as { response?: { data?: unknown } })?.response?.data;
      setAddError(typeof msg === 'string' ? msg : 'Failed to add range');
    } finally {
      setAdding(false);
    }
  };

  const handleDelete = async (r: ScopedRange) => {
    try {
      if (!networkId) {
        await customPrivateRangeService.delete(r.id);
        onDeleted(r.id);
      } else if (r.scope === 'network') {
        await networkAddressService.revert(networkId, 'custom-private-ranges', r.id);
        onChanged();
      } else {
        // The default's override: switch it off in this network only.
        await networkAddressService.put(networkId, 'custom-private-ranges', {
          cidr: r.cidr,
          hidden: true,
        });
        onChanged();
      }
    } catch (e: unknown) {
      const msg = (e as { response?: { data?: unknown } })?.response?.data;
      setAddError(typeof msg === 'string' ? msg : 'Failed to delete range');
    }
  };

  return (
    <div className="mt-4 pt-2 border-t">
      <button
        type="button"
        className={cn(
          buttonVariants({ variant: 'link', size: 'sm' }),
          'p-0 text-muted-foreground no-underline flex items-center gap-1'
        )}
        style={{ fontSize: '0.8rem' }}
        onClick={() => setOpen(o => !o)}
      >
        <Icon name={open ? 'chevron-up' : 'chevron-down'} aria-hidden="true" />
        <SlidersHorizontalIcon className="ml-1" aria-hidden="true" />
        Classification overrides
        {customRanges.length > 0 && (
          <span
            className={cn(
              badgeVariants({ variant: 'default' }),
              'bg-secondary ml-1 text-secondary-foreground'
            )}
            style={{ fontSize: '0.7rem' }}
          >
            {customRanges.length}
          </span>
        )}
      </button>

      {open && (
        <div className="mt-2" style={{ fontSize: '0.82rem' }}>
          <p className="text-muted-foreground mb-2" style={{ fontSize: '0.78rem' }}>
            Force an IP or CIDR to be treated as internal or external, overriding the automatic
            RFC1918 sort (e.g. a public address used by a private terminal, or a private range that
            is actually reached over the internet).
            {networkId && (
              <>
                {' '}
                Changes here apply to this network only; overrides for every network are set in
                Settings › Address defaults.
              </>
            )}
          </p>
          {customRanges.length > 0 && (
            <table className="data-table data-table-sm data-table-borderless mb-2">
              <tbody>
                {customRanges.map(r => (
                  <tr key={r.id}>
                    <td className="font-mono py-1 pl-0">{r.cidr}</td>
                    <td className="py-1">
                      <span
                        className={cn(
                          badgeVariants({ variant: 'secondary' }),
                          `${r.classification === 'PUBLIC' ? 'bg-primary' : 'bg-secondary'}`
                        )}
                        style={{ fontSize: '0.68rem' }}
                      >
                        <Icon
                          name={r.classification === 'PUBLIC' ? 'globe' : 'house'}
                          className="mr-1"
                          aria-hidden="true"
                        />
                        {r.classification === 'PUBLIC' ? 'Public' : 'Private'}
                      </span>
                      {r.scope === 'network' && (
                        <span
                          className={cn(badgeVariants({ variant: 'default' }), 'bg-primary ml-1')}
                          style={{ fontSize: '0.62rem' }}
                        >
                          {r.overridesDefault ? 'overridden here' : 'this network'}
                        </span>
                      )}
                    </td>
                    <td className="text-right py-1 pr-0">
                      <button
                        type="button"
                        className={cn(
                          buttonVariants({ variant: 'link', size: 'sm' }),
                          'p-0 text-destructive'
                        )}
                        onClick={() => handleDelete(r)}
                        aria-label={
                          !networkId || r.scope === 'network'
                            ? `Remove the override for ${r.cidr}`
                            : `Switch off the default override for ${r.cidr} in this network`
                        }
                      >
                        <Trash2Icon aria-hidden="true" />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          <div className="flex gap-2 flex-wrap items-center">
            <Input
              type="text"
              className="h-8 text-sm font-mono tp-compact-search"
              style={{ maxWidth: 160 }}
              placeholder="IP or CIDR"
              value={cidr}
              onChange={e => setCidr(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && handleAdd()}
            />
            <NativeSelect
              className="tp-compact-search"
              style={{ maxWidth: 120 }}
              value={classification}
              onChange={e => setClassification(e.target.value as IpClassification)}
              aria-label="Treat as"
              size="sm"
            >
              <option value="PRIVATE">Private</option>
              <option value="PUBLIC">Public</option>
            </NativeSelect>
            <Button type="button" size="sm" onClick={handleAdd} disabled={adding || !cidr.trim()}>
              {adding ? 'Adding…' : 'Add'}
            </Button>
          </div>
          {addError && (
            <div className="text-destructive mt-1" style={{ fontSize: '0.78rem' }}>
              {addError}
            </div>
          )}
        </div>
      )}
    </div>
  );
}

export const IpDriftPanel = ({
  networkId,
  snapshots,
  subnets = [],
  settings,
}: IpDriftPanelProps) => {
  const [selectedAbsent, setSelectedAbsent] = useState<AbsentEntity | null>(null);
  const [selectedIp, setSelectedIp] = useState<SelectedIp>(null);
  const [privateIps, setPrivateIps] = useState<EntityGroup>({ active: [], absent: [] });
  const [publicIps, setPublicIps] = useState<EntityGroup>({ active: [], absent: [] });
  const [customRanges, setCustomRanges] = useState<CustomPrivateRange[]>([]);
  const [loading, setLoading] = useState(false);
  const [search, setSearch] = useState('');

  const sorted = [...snapshots].sort((a, b) => a.snapshotOrder - b.snapshotOrder);
  const latestSnap = sorted[sorted.length - 1];
  const latestFileId = latestSnap?.fileId ?? '';
  const latestStartTime = (latestSnap?.startTime as unknown as string | null) ?? null;

  const [rangesKey, setRangesKey] = useState(0);
  useEffect(() => {
    let alive = true;
    (networkId
      ? networkAddressService
          .list(networkId, 'custom-private-ranges')
          .then(rows => networkAddressService.visible(rows).map(toRange))
      : customPrivateRangeService.list()
    )
      .then(r => {
        if (alive) setCustomRanges(r);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [networkId, rangesKey]);

  useEffect(() => {
    if (sorted.length === 0) return;
    setLoading(true);
    Promise.all(
      sorted.map(snap =>
        apiClient
          // Distinct IPs are computed server-side, so we no longer pull every conversation row
          // (which truncated at the backend's pageSize cap and dropped IPs on busy snapshots).
          .get<string[]>(API_ENDPOINTS.DISTINCT_IPS(snap.fileId))
          .then(r => ({ snap, ips: new Set(r.data) }))
          .catch(() => ({ snap, ips: new Set<string>() }))
      )
    ).then(results => {
      const latestIps = results[results.length - 1]?.ips ?? new Set<string>();
      const lastSeen = new Map<string, NetworkSnapshot>();
      for (const { snap, ips } of results) {
        for (const ip of ips) lastSeen.set(ip, snap);
      }

      const sortIps = (ips: string[]) => ips.sort(compareIps);

      const buildGroup = (filter: (ip: string) => boolean): EntityGroup => {
        const active = sortIps(Array.from(latestIps).filter(filter));
        const absent: AbsentEntity[] = [];
        for (const [ip, snap] of lastSeen.entries()) {
          if (!latestIps.has(ip) && filter(ip)) {
            absent.push({
              key: ip,
              type: 'IP',
              lastSeenFileName: snap.fileName,
              lastSeenStartTime: snap.startTime,
              lastSeenFileId: snap.fileId,
              presence: presenceOf(snap, sorted, settings),
            });
          }
        }
        absent.sort((a, b) => compareIps(a.key, b.key));
        return { active, absent };
      };

      setPrivateIps(buildGroup(ip => isPrivateIp(ip, customRanges)));
      setPublicIps(buildGroup(ip => !isPrivateIp(ip, customRanges)));
      setLoading(false);
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [
    snapshots.map(s => s.id).join(','),
    settings?.inactivityMode,
    settings?.inactivityThreshold,
    customRanges,
  ]);

  if (loading) {
    return (
      <div className="text-muted-foreground text-sm text-center py-4">
        <Spinner animation="border" size="sm" className="mr-2" />
        Loading…
      </div>
    );
  }

  const hasData =
    privateIps.active.length +
      privateIps.absent.length +
      publicIps.active.length +
      publicIps.absent.length >
    0;

  if (!hasData) {
    return (
      <div className="text-muted-foreground text-sm text-center py-4">
        No IP data yet. Add at least one snapshot.
      </div>
    );
  }

  const allActive = [...privateIps.active, ...publicIps.active];
  const allAbsent = [...privateIps.absent, ...publicIps.absent];
  const hasAbsent = allAbsent.length > 0;

  // Build subnet groups when subnets are defined
  const subnetGroups: { subnet: SubnetDefinition; active: string[]; absent: AbsentEntity[] }[] = [];
  let unmatchedActive: string[] = [];
  let unmatchedAbsent: AbsentEntity[] = [];

  if (subnets.length > 0) {
    const matched = new Set<string>();
    for (const subnet of subnets) {
      const active = allActive.filter(ip => ipInCidr(ip, subnet.cidr));
      const absent = allAbsent.filter(e => ipInCidr(e.key, subnet.cidr));
      if (active.length > 0 || absent.length > 0) {
        subnetGroups.push({ subnet, active, absent });
        active.forEach(ip => matched.add(ip));
        absent.forEach(e => matched.add(e.key));
      }
    }
    unmatchedActive = allActive.filter(ip => !matched.has(ip));
    unmatchedAbsent = allAbsent.filter(e => !matched.has(e.key));
  }

  const useSubnetGroups = subnets.length > 0;

  const q = search.trim().toLowerCase();
  const filterIps = (ips: string[]) => (q ? ips.filter(ip => ip.includes(q)) : ips);
  const filterAbsent = (ents: AbsentEntity[]) => (q ? ents.filter(e => e.key.includes(q)) : ents);

  return (
    <>
      {/* Search */}
      {hasData && (
        <div className="mb-4">
          <Input
            type="search"
            className="h-8 text-sm"
            placeholder="Search IP addresses…"
            value={search}
            onChange={e => setSearch(e.target.value)}
          />
        </div>
      )}
      {useSubnetGroups ? (
        <>
          {subnetGroups.map(({ subnet, active, absent }) => (
            <div key={subnet.cidr} className="mb-4">
              <small className="text-muted-foreground font-semibold block mb-1">
                <NetworkIcon className="mr-1" aria-hidden="true" />
                {subnet.label ? (
                  <>
                    {subnet.label} <span className="font-normal font-mono">({subnet.cidr})</span>
                  </>
                ) : (
                  <span className="font-mono">{subnet.cidr}</span>
                )}
              </small>
              <IpBadgeGroup
                items={filterIps(active)}
                absentItems={filterAbsent(absent)}
                onAbsentClick={setSelectedAbsent}
                onActiveClick={ip =>
                  setSelectedIp({
                    ip,
                    fileId: latestFileId,
                    isActive: true,
                    lastSeenTime: latestStartTime,
                  })
                }
              />
            </div>
          ))}
          {unmatchedActive.filter(ip => isPrivateIp(ip, customRanges)).length > 0 ||
          unmatchedAbsent.filter(e => isPrivateIp(e.key, customRanges)).length > 0 ? (
            <div className="mb-4">
              <small className="text-muted-foreground font-semibold block mb-1">
                <HouseIcon className="mr-1" aria-hidden="true" />
                Private
                <ClassificationInfo />
              </small>
              <IpBadgeGroup
                items={filterIps(unmatchedActive.filter(ip => isPrivateIp(ip, customRanges)))}
                absentItems={filterAbsent(
                  unmatchedAbsent.filter(e => isPrivateIp(e.key, customRanges))
                )}
                onAbsentClick={setSelectedAbsent}
                onActiveClick={ip =>
                  setSelectedIp({
                    ip,
                    fileId: latestFileId,
                    isActive: true,
                    lastSeenTime: latestStartTime,
                  })
                }
              />
            </div>
          ) : null}
          {unmatchedActive.filter(ip => !isPrivateIp(ip, customRanges)).length > 0 ||
          unmatchedAbsent.filter(e => !isPrivateIp(e.key, customRanges)).length > 0 ? (
            <div className="mb-4">
              <small className="text-muted-foreground font-semibold block mb-1">
                <GlobeIcon className="mr-1" aria-hidden="true" />
                Public
                <ClassificationInfo />
              </small>
              <IpBadgeGroup
                items={filterIps(unmatchedActive.filter(ip => !isPrivateIp(ip, customRanges)))}
                absentItems={filterAbsent(
                  unmatchedAbsent.filter(e => !isPrivateIp(e.key, customRanges))
                )}
                onAbsentClick={setSelectedAbsent}
                onActiveClick={ip =>
                  setSelectedIp({
                    ip,
                    fileId: latestFileId,
                    isActive: true,
                    lastSeenTime: latestStartTime,
                  })
                }
              />
            </div>
          ) : null}
        </>
      ) : (
        <>
          {(privateIps.active.length > 0 || privateIps.absent.length > 0) && (
            <div className="mb-4">
              <small className="text-muted-foreground font-semibold block mb-2">
                <HouseIcon className="mr-1" aria-hidden="true" />
                Private
                <ClassificationInfo />
              </small>
              <IpBadgeGroup
                items={filterIps(privateIps.active)}
                absentItems={filterAbsent(privateIps.absent)}
                onAbsentClick={setSelectedAbsent}
                onActiveClick={ip =>
                  setSelectedIp({
                    ip,
                    fileId: latestFileId,
                    isActive: true,
                    lastSeenTime: latestStartTime,
                  })
                }
              />
            </div>
          )}
          {(publicIps.active.length > 0 || publicIps.absent.length > 0) && (
            <div className="mb-4">
              <small className="text-muted-foreground font-semibold block mb-2">
                <GlobeIcon className="mr-1" aria-hidden="true" />
                Public
                <ClassificationInfo />
              </small>
              <IpBadgeGroup
                items={filterIps(publicIps.active)}
                absentItems={filterAbsent(publicIps.absent)}
                onAbsentClick={setSelectedAbsent}
                onActiveClick={ip =>
                  setSelectedIp({
                    ip,
                    fileId: latestFileId,
                    isActive: true,
                    lastSeenTime: latestStartTime,
                  })
                }
              />
            </div>
          )}
        </>
      )}
      {hasAbsent && (
        <small className="text-muted-foreground block mt-1">
          <InfoIcon className="mr-1" aria-hidden="true" />
          Struck-through addresses are {describeRule(settings)}; dashed ones are quiet (not in the
          latest capture, but still within this network's rule). Click for details.
        </small>
      )}
      <PrivateOverridesSection
        networkId={networkId}
        customRanges={customRanges}
        onSaved={r => setCustomRanges(prev => [r, ...prev.filter(x => x.cidr !== r.cidr)])}
        onDeleted={id => setCustomRanges(prev => prev.filter(r => r.id !== id))}
        onChanged={() => setRangesKey(k => k + 1)}
      />
      {selectedAbsent && (
        // Gone: the host card from the capture it was last seen in.
        <HostDetailModal
          ip={selectedAbsent.key}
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
      {selectedIp && (
        <HostDetailModal
          ip={selectedIp.ip}
          fileId={selectedIp.fileId}
          monitor={{
            isActive: selectedIp.isActive,
            lastSeenTime: selectedIp.lastSeenTime,
            snapshots,
          }}
          onClose={() => setSelectedIp(null)}
        />
      )}
    </>
  );
};
