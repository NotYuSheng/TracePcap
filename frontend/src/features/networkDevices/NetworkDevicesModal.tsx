import { SideDrawer } from '@components/common/SideDrawer';
import { InfoHint } from '@components/common/InfoHint';
import { useEffect, useMemo, useState } from 'react';
import { Button, buttonVariants } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { Check } from '@components/common/Check';
import { Link } from 'react-router-dom';
import { Alert } from '@components/common/Alert';
import { Pagination } from '@/components/common/Pagination';
import { deviceTypeLabel } from '@/utils/deviceType';
import type { DeviceType } from '@/types';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import { CarriedNameTag } from './CarriedNameTag';
import {
  networkDeviceService,
  type DeviceLink,
  type DeviceLinkSuggestion,
  type DeviceShow,
  type NetworkDevice,
  type NetworkDeviceCounts,
} from './networkDeviceService';
import { badgeVariants } from '@/components/ui/badge';
import { cn } from '@/lib/utils';
import { ArrowLeftIcon, InfoIcon } from 'lucide-react';

function apiMessage(err: unknown): string | null {
  return (err as { response?: { data?: { message?: string } } })?.response?.data?.message ?? null;
}

const STRENGTH_BADGE: Record<string, string> = {
  strong: 'bg-primary/10 text-primary',
  medium: 'bg-sky-500/10 text-sky-700 dark:text-sky-300',
  weak: 'bg-muted text-foreground',
};

/** A decision being made: which two MACs, and same or not. */
interface Pending {
  macA: string;
  macB: string;
  name: string;
  decision: 'same' | 'not_same';
}

const PAGE_SIZE = 20;

const MAC_KIND_BADGE: Record<NetworkDevice['macKind'], { text: string; cls: string } | null> = {
  HARDWARE: null,
  PRIVATE: { text: 'Private MAC', cls: 'bg-sky-500/10 text-sky-700 dark:text-sky-300' },
  VIRTUAL_MACHINE: { text: 'Virtual machine', cls: 'bg-muted text-muted-foreground' },
  CONTAINER: { text: 'Container', cls: 'bg-muted text-muted-foreground' },
};

const SEVERITY_DOT: Record<string, string> = {
  high: 'bg-danger',
  medium: 'bg-warning',
  info: 'bg-info',
};

interface Props {
  show: boolean;
  networkId: string;
  networkName: string;
  snapshots: NetworkSnapshot[];
  onHide: () => void;
}

/** Snapshot n (1-based) to the first and last it covers, e.g. "snapshots 1–3". */
/** How a device was seen holding an address (#1681), in words, strongest first. */
const SEEN_BY: Record<string, string> = {
  dhcp: 'DHCP lease',
  arp: 'ARP / ND claim',
  traffic: 'traffic only',
};
const seenByText = (seenBy?: string[] | null) =>
  (seenBy ?? []).map(s => SEEN_BY[s] ?? s).join(', ');

function range(a: { firstSnapshot: number; lastSnapshot: number }): string {
  return a.firstSnapshot === a.lastSnapshot
    ? `snapshot ${a.firstSnapshot}`
    : `snapshots ${a.firstSnapshot}–${a.lastSnapshot}`;
}

/**
 * A monitored network's devices across its snapshots (#918 slice 4): one row per MAC, wherever the
 * device was on the network, with anything irregular about its MAC.
 */
export function NetworkDevicesModal({ show, networkId, networkName, snapshots, onHide }: Props) {
  const [q, setQ] = useState('');
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<DeviceShow>('all');
  // Names carried from an earlier snapshot by MAC (#1464) shown under the address instead.
  const [observedOnly, setObservedOnly] = useState(false);
  const [page, setPage] = useState(1);
  const [rows, setRows] = useState<NetworkDevice[]>([]);
  const [total, setTotal] = useState(0);
  const [totalPages, setTotalPages] = useState(0);
  const [counts, setCounts] = useState<NetworkDeviceCounts | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<NetworkDevice | null>(null);
  const [helpOpen, setHelpOpen] = useState(false);
  const [suggestions, setSuggestions] = useState<DeviceLinkSuggestion[]>([]);
  const [pending, setPending] = useState<Pending | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  // Bumped after a decision, so the list, counts and suggestions are read again.
  const [version, setVersion] = useState(0);

  // Search as you type, without a request per keystroke.
  useEffect(() => {
    const t = setTimeout(() => {
      setQuery(q.trim());
      setPage(1);
    }, 250);
    return () => clearTimeout(t);
  }, [q]);

  useEffect(() => {
    if (!show) return;
    networkDeviceService
      .counts(networkId)
      .then(setCounts)
      .catch(() => setCounts(null));
    networkDeviceService
      .suggestions(networkId)
      .then(setSuggestions)
      .catch(() => setSuggestions([]));
  }, [show, networkId, version]);

  useEffect(() => {
    if (!show) return;
    let alive = true;
    setLoading(true);
    setError(null);
    networkDeviceService
      .list(networkId, {
        q: query,
        show: filter,
        observedNamesOnly: observedOnly,
        page,
        pageSize: PAGE_SIZE,
      })
      .then(r => {
        if (!alive) return;
        setRows(r.data);
        setTotal(r.total);
        setTotalPages(r.totalPages);
      })
      .catch(() => {
        if (alive) setError("Couldn't load this network's devices.");
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [show, networkId, query, filter, observedOnly, page, version]);

  const decide = async (p: Pending, reason: string) => {
    await networkDeviceService.decide(networkId, {
      macA: p.macA,
      macB: p.macB,
      decision: p.decision,
      reason,
    });
    setPending(null);
    setSelected(null);
    setVersion(v => v + 1);
  };

  const undo = async (link: DeviceLink) => {
    setActionError(null);
    try {
      await networkDeviceService.undo(networkId, link.id);
      setSelected(null);
      setVersion(v => v + 1);
    } catch (e) {
      setActionError(apiMessage(e) ?? "Couldn't undo that.");
    }
  };

  const chips: { key: DeviceShow; label: string; count?: number }[] = [
    { key: 'all', label: 'All', count: counts?.all },
    { key: 'irregular', label: 'Irregular', count: counts?.irregular },
    { key: 'private', label: 'Private MAC', count: counts?.privateMac },
  ];

  return (
    <>
      <SideDrawer
        show={show}
        onHide={selected ? () => setSelected(null) : onHide}
        title={
          <>
            {selected ? (
              <>
                <button
                  type="button"
                  className={cn(buttonVariants({ variant: 'link' }), 'h-auto p-0')}
                  onClick={() => setSelected(null)}
                >
                  <ArrowLeftIcon aria-hidden="true" className="mr-1" />
                  Devices
                </button>
                <span>{selected.name ?? selected.mac}</span>
                {selected.carriedName && selected.name && (
                  <CarriedNameTag
                    id={`carried-title-${selected.mac}`}
                    name={selected.name}
                    carried={selected.carriedName}
                  />
                )}
              </>
            ) : (
              <>
                Devices
                <button
                  type="button"
                  aria-label="How devices are recognised"
                  aria-expanded={helpOpen}
                  className={cn(
                    buttonVariants({ variant: 'link' }),
                    'h-auto p-0 text-muted-foreground'
                  )}
                  style={{ fontSize: '0.9rem', lineHeight: 1 }}
                  onClick={() => setHelpOpen(o => !o)}
                >
                  <InfoIcon aria-hidden="true" />
                </button>
              </>
            )}
          </>
        }
        titleId="network-devices-title"
        wide
      >
        {selected ? (
          <>
            {actionError && (
              <Alert variant="danger" className="text-sm py-2">
                {actionError}
              </Alert>
            )}
            <DeviceDetail
              device={selected}
              snapshots={snapshots}
              onNavigate={onHide}
              onUndo={undo}
            />
          </>
        ) : (
          <>
            <p className="text-muted-foreground text-sm mb-2">
              {networkName} · {snapshots.length} snapshot{snapshots.length === 1 ? '' : 's'} · one
              row per device, wherever it was on the network
            </p>
            {helpOpen && (
              <Alert variant="info" className="text-sm py-2" data-testid="devices-help">
                A device is recognised by its <strong>MAC</strong>, so a laptop that moved from one
                address to another is one row, and two devices that shared an address are two. Hosts
                outside the local network have no MAC of their own (their frames carry the router's)
                and aren't listed. <strong>Irregular</strong> devices have a MAC that may not
                identify one machine: a virtual machine or container MAC, or one MAC answering as
                two machines at once. <strong>Private</strong> MACs are made up by the device
                (phones do this per network) and can change, so the same phone may appear under more
                than one.
              </Alert>
            )}

            <div className="flex flex-wrap items-center gap-2 mb-4">
              <Label htmlFor="devices-search" className="sr-only">
                Search devices
              </Label>
              <Input
                id="devices-search"
                type="search"
                placeholder="Search name, MAC, address, vendor or label"
                value={q}
                onChange={e => setQ(e.target.value)}
                style={{ flex: '1 1 280px', maxWidth: 420 }}
                className="h-8 text-sm"
              />
              <div role="group" aria-label="Show" className="flex gap-1">
                {chips.map(c => (
                  <Button
                    key={c.key}
                    type="button"
                    size="sm"
                    variant={filter === c.key ? 'default' : 'outline'}
                    aria-pressed={filter === c.key}
                    onClick={() => {
                      setFilter(c.key);
                      setPage(1);
                    }}
                  >
                    {c.label}
                    {c.count != null && (
                      <>
                        {' '}
                        <span>{c.count}</span>
                      </>
                    )}
                  </Button>
                ))}
              </div>
              <Check
                type="switch"
                id="devices-observed-names"
                className="mb-0 text-sm self-center"
                label="Observed names only"
                checked={observedOnly}
                onChange={e => {
                  setObservedOnly(e.target.checked);
                  setPage(1);
                }}
              />
            </div>

            {error && (
              <Alert variant="danger" className="text-sm py-2">
                {error}
              </Alert>
            )}

            {filter === 'all' &&
              !query &&
              suggestions.slice(0, 3).map(sg => (
                <Alert
                  key={sg.macA + sg.macB}
                  variant="warning"
                  className="text-sm py-2"
                  data-testid="device-suggestion"
                >
                  <div className="flex flex-wrap gap-2 items-start justify-between">
                    <div style={{ flex: '1 1 420px', minWidth: 0 }}>
                      <strong>
                        2 private MACs look like one device{sg.nameB ? `: ${sg.nameB}` : ''}
                      </strong>
                      <div>
                        <span className="font-mono">{sg.macA}</span> in{' '}
                        {range({
                          firstSnapshot: sg.firstSnapshotA,
                          lastSnapshot: sg.lastSnapshotA,
                        })}
                        , then <span className="font-mono">{sg.macB}</span> in{' '}
                        {range({
                          firstSnapshot: sg.firstSnapshotB,
                          lastSnapshot: sg.lastSnapshotB,
                        })}
                        .
                      </div>
                      <ul className="list-none pl-0 mb-0 mt-1">
                        {sg.evidence.map(e => (
                          <li key={e.what} className="flex gap-2 items-start">
                            <span
                              className={cn(
                                badgeVariants({ variant: 'secondary' }),
                                `${STRENGTH_BADGE[e.strength] ?? ''}`
                              )}
                              style={{ minWidth: 58 }}
                            >
                              {e.strength}
                            </span>
                            <span>
                              <strong>{e.what}.</strong> {e.detail}
                            </span>
                          </li>
                        ))}
                      </ul>
                    </div>
                    <div className="flex gap-2 shrink-0">
                      <Button
                        type="button"
                        size="sm"
                        onClick={() =>
                          setPending({
                            macA: sg.macA,
                            macB: sg.macB,
                            name: sg.nameB ?? sg.macB,
                            decision: 'same',
                          })
                        }
                      >
                        Same device
                      </Button>
                      <Button
                        variant="outline"
                        type="button"
                        size="sm"
                        onClick={() =>
                          setPending({
                            macA: sg.macA,
                            macB: sg.macB,
                            name: sg.nameB ?? sg.macB,
                            decision: 'not_same',
                          })
                        }
                      >
                        Not the same
                      </Button>
                    </div>
                  </div>
                </Alert>
              ))}
            {filter === 'all' && !query && suggestions.length > 3 && (
              <p className="text-sm text-muted-foreground">
                And {suggestions.length - 3} more possible matches.
              </p>
            )}

            {!error && !loading && rows.length === 0 && (
              <p className="text-muted-foreground text-sm" data-testid="devices-empty">
                {query || filter !== 'all'
                  ? 'No devices match.'
                  : 'No devices yet: add a snapshot with local traffic to see its devices.'}
              </p>
            )}

            {rows.length > 0 && (
              <div className="overflow-x-auto">
                <table className="data-table data-table-sm align-top text-sm mb-2">
                  <thead>
                    <tr className="text-muted-foreground">
                      <th scope="col">Device</th>
                      <th scope="col">MAC</th>
                      <th scope="col">Addresses it used</th>
                      <th scope="col">Seen in</th>
                      <th scope="col">Label</th>
                      <th scope="col">Irregularities</th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map(d => (
                      <tr key={d.mac} data-testid="device-row">
                        <td>
                          <button
                            type="button"
                            className={cn(
                              buttonVariants({ variant: 'link' }),
                              'p-0 font-semibold text-left'
                            )}
                            onClick={() => setSelected(d)}
                          >
                            {d.name ?? d.mac}
                          </button>
                          {d.carriedName && d.name && (
                            <CarriedNameTag
                              id={`carried-${d.mac}`}
                              name={d.name}
                              carried={d.carriedName}
                            />
                          )}
                          {d.deviceType && (
                            <div className="text-muted-foreground">
                              {deviceTypeLabel(d.deviceType as DeviceType)}
                            </div>
                          )}
                        </td>
                        <td>
                          {d.macs.map(m => (
                            <div key={m} className="font-mono">
                              {m}
                            </div>
                          ))}
                          {d.vendor && <div className="text-muted-foreground">{d.vendor}</div>}
                          {MAC_KIND_BADGE[d.macKind] && (
                            <span
                              className={cn(
                                badgeVariants({ variant: 'secondary' }),
                                `${MAC_KIND_BADGE[d.macKind]!.cls}`
                              )}
                            >
                              {MAC_KIND_BADGE[d.macKind]!.text}
                            </span>
                          )}
                        </td>
                        <td>
                          {d.addresses.map(a => (
                            <div key={a.ip}>
                              <span className="font-mono">{a.ip}</span>{' '}
                              <span className="text-muted-foreground">{range(a)}</span>
                            </div>
                          ))}
                        </td>
                        <td>
                          <SeenStrip device={d} snapshots={snapshots} />
                        </td>
                        <td>
                          {d.label ? (
                            <span
                              className={cn(
                                badgeVariants({ variant: 'default' }),
                                'bg-primary/10 text-primary'
                              )}
                            >
                              {d.label}
                            </span>
                          ) : (
                            <span className="text-muted-foreground">—</span>
                          )}
                        </td>
                        <td style={{ maxWidth: 300 }}>
                          <Flags device={d} />
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            {totalPages > 1 && (
              <Pagination
                currentPage={page}
                totalPages={totalPages}
                totalItems={total}
                pageSize={PAGE_SIZE}
                onPageChange={setPage}
                showPageSizeSelector={false}
              />
            )}
          </>
        )}
      </SideDrawer>
      <DecisionModal pending={pending} onHide={() => setPending(null)} onSubmit={decide} />
    </>
  );
}

/** Asks for the reason behind a same / not-the-same decision, and records it. */
function DecisionModal({
  pending,
  onHide,
  onSubmit,
}: {
  pending: Pending | null;
  onHide: () => void;
  onSubmit: (p: Pending, reason: string) => Promise<void>;
}) {
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => {
    setReason('');
    setErr(null);
  }, [pending]);
  if (!pending) return null;
  const same = pending.decision === 'same';
  const save = async () => {
    setBusy(true);
    setErr(null);
    try {
      await onSubmit(pending, reason.trim());
    } catch (e) {
      setErr(apiMessage(e) ?? "Couldn't save that.");
    } finally {
      setBusy(false);
    }
  };
  return (
    <SideDrawer
      show
      onHide={() => !busy && onHide()}
      closable={!busy}
      title={same ? 'Same device?' : 'Not the same device?'}
      titleId="same-device-title"
      footer={
        <>
          <Button variant="outline" type="button" onClick={onHide} disabled={busy}>
            Cancel
          </Button>
          <Button type="button" onClick={save} disabled={busy || !reason.trim()}>
            {same ? 'Link as one device' : 'Mark as different'}
          </Button>
        </>
      }
    >
      <div className="text-sm">
        <p>
          <span className="font-mono">{pending.macA}</span> and{' '}
          <span className="font-mono">{pending.macB}</span>
          {same
            ? ' will show as one device, in every snapshot. Its label then applies under both MACs.'
            : " won't be suggested as one device again."}{' '}
          Your reason is kept and audited, and you can undo it from the device.
        </p>
        {err && (
          <Alert variant="danger" className="py-2">
            {err}
          </Alert>
        )}
        <Label htmlFor="device-link-reason">Reason</Label>
        <Textarea
          id="device-link-reason"
          rows={2}
          value={reason}
          onChange={e => setReason(e.target.value)}
          placeholder={
            same
              ? "e.g. Bob's phone rotated its private address"
              : 'e.g. two staff with the same phone model'
          }
        />
      </div>
    </SideDrawer>
  );
}

/** One square per snapshot, filled where the device was seen. */
function SeenStrip({ device, snapshots }: { device: NetworkDevice; snapshots: NetworkSnapshot[] }) {
  const seen = useMemo(() => new Set(device.seenInFileIds), [device.seenInFileIds]);
  return (
    <div
      role="img"
      aria-label={`Seen in ${seen.size} of ${snapshots.length} snapshots`}
      className="flex gap-1 pt-1"
      data-testid="device-seen"
    >
      {snapshots.map(s => (
        <span
          key={s.id}
          className={seen.has(s.fileId) ? 'bg-primary' : 'bg-muted'}
          style={{ width: 10, height: 10, borderRadius: 2, display: 'inline-block' }}
        />
      ))}
    </div>
  );
}

function Flags({ device }: { device: NetworkDevice }) {
  if (device.flags.length === 0) return <span className="text-muted-foreground">—</span>;
  return (
    <>
      {device.flags.map(f => (
        <div
          key={f.kind + f.text}
          className="flex gap-2 items-start mb-1"
          data-testid="device-flag"
        >
          <span
            className={`rounded-full shrink-0 ${SEVERITY_DOT[f.severity] ?? 'bg-secondary'}`}
            style={{ width: 8, height: 8, marginTop: 5 }}
            aria-hidden="true"
          />
          <span>
            <span className="sr-only">{f.severity}: </span>
            {f.text}
          </span>
        </div>
      ))}
    </>
  );
}

/** One device: where it was in each snapshot, its irregularities and its label. */
function DeviceDetail({
  device,
  snapshots,
  onNavigate,
  onUndo,
}: {
  device: NetworkDevice;
  snapshots: NetworkSnapshot[];
  onNavigate: () => void;
  onUndo: (link: DeviceLink) => void;
}) {
  const seen = new Set(device.seenInFileIds);
  const badge = MAC_KIND_BADGE[device.macKind];
  return (
    <div className="text-sm" data-testid="device-detail">
      <p className="text-muted-foreground mb-4">
        <span className="font-mono">{device.macs.join(', ')}</span>
        {device.vendor && <> · {device.vendor}</>}
        {device.deviceType && <> · {deviceTypeLabel(device.deviceType as DeviceType)}</>}
        {badge && (
          <span className={cn(badgeVariants({ variant: 'secondary' }), `ml-2 ${badge.cls}`)}>
            {badge.text}
          </span>
        )}
      </p>

      <h6 className="text-muted-foreground font-normal border-b pb-1">Where it was</h6>
      <div className="overflow-x-auto mb-4">
        <table
          className="data-table data-table-sm data-table-borderless mb-0"
          style={{ width: 'auto' }}
        >
          <thead>
            <tr className="text-muted-foreground">
              <th scope="col">Address</th>
              <th scope="col" className="font-normal">
                Seen by
                <InfoHint
                  id="device-address-seen-by"
                  title="How it was seen holding the address"
                  kind="How it works"
                  source="DHCP leases, ARP and the capture's frames"
                  docs="features/network-devices"
                >
                  <p className="mb-2">
                    Strongest first. <strong>DHCP lease</strong>: a DHCP server gave this address to
                    the device&apos;s MAC. <strong>ARP claim</strong>: the device announced the
                    address as its own (ARP, or neighbour discovery for IPv6).
                  </p>
                  <p className="mb-0">
                    <strong>Traffic only</strong>: frames from the address carried the MAC, and
                    nothing else ties them. A router&apos;s MAC does this for every host beyond it,
                    so it&apos;s the weakest.
                  </p>
                </InfoHint>
              </th>
              {snapshots.map((s, i) => (
                <th key={s.id} scope="col" className="text-center font-normal">
                  {i + 1}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {device.addresses.map(a => (
              <tr key={a.ip}>
                <th scope="row" className="font-mono font-normal">
                  {a.ip}
                </th>
                <td
                  className="text-sm text-muted-foreground whitespace-nowrap"
                  data-testid="address-seen-by"
                >
                  {seenByText(a.seenBy) || '—'}
                </td>
                {snapshots.map((s, i) => {
                  const on =
                    seen.has(s.fileId) && i + 1 >= a.firstSnapshot && i + 1 <= a.lastSnapshot;
                  return (
                    <td key={s.id} className="text-center">
                      <span
                        className={on ? 'bg-primary' : 'bg-muted'}
                        style={{ width: 22, height: 14, borderRadius: 3, display: 'inline-block' }}
                        aria-label={
                          on ? `Seen in snapshot ${i + 1}` : `Not seen in snapshot ${i + 1}`
                        }
                        role="img"
                      />
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <h6 className="text-muted-foreground font-normal border-b pb-1">Irregularities</h6>
      <div className="mb-4">
        <Flags device={device} />
      </div>

      {(device.hostnames?.length ?? 0) > 0 && (
        <>
          <h6 className="text-muted-foreground font-normal border-b pb-1">What it was called</h6>
          <ul className="list-none pl-0 mb-4" data-testid="device-hostnames">
            {device.hostnames!.map(h => (
              <li key={h.name} className="mb-1">
                <span className="font-mono">{h.name}</span>{' '}
                <span className="text-muted-foreground">
                  {range(h)}
                  {h.source && ` · from ${h.source.replace(/_/g, ' ')}`}
                </span>
              </li>
            ))}
          </ul>
        </>
      )}

      {device.links.length > 0 && (
        <>
          <h6 className="text-muted-foreground font-normal border-b pb-1">Your decisions</h6>
          <ul className="list-none pl-0 mb-4" data-testid="device-links">
            {device.links.map(l => (
              <li key={l.id} className="mb-1">
                <strong>{l.decision === 'same' ? 'Same device' : 'Not the same'}:</strong>{' '}
                <span className="font-mono">{l.macA}</span> and{' '}
                <span className="font-mono">{l.macB}</span>
                {' · '}
                {l.reason}
                {l.actor && <span className="text-muted-foreground"> ({l.actor})</span>}
                <button
                  type="button"
                  className={cn(
                    buttonVariants({ variant: 'link' }),
                    'p-0 ml-2 align-baseline text-sm'
                  )}
                  onClick={() => onUndo(l)}
                >
                  Undo
                </button>
              </li>
            ))}
          </ul>
        </>
      )}

      <h6 className="text-muted-foreground font-normal border-b pb-1">Label</h6>
      <p className="mb-4">
        {device.label ?? <span className="text-muted-foreground">None yet.</span>}{' '}
        <span className="text-muted-foreground">
          Set it on the device's node in a snapshot; it follows the device's MAC into later
          snapshots.
        </span>
      </p>

      {device.lastFileId && (
        <Link to={`/analysis/${device.lastFileId}`} onClick={onNavigate}>
          Open the latest snapshot it was seen in
        </Link>
      )}
    </div>
  );
}
