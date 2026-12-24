import { formatClock, formatDate } from '@/utils/formatters/time';

import { Spinner } from '@components/common/Spinner/Spinner';
import { useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { cn } from '@/lib/utils';
import { Button, buttonVariants } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogFooter,
} from '@/components/ui/dialog';
import { PermissionLock } from '@components/common/PermissionLock';
import { usePermission } from '@/features/me/useMe';
import { Alert } from '@components/common/Alert';
import { monitorService } from '@/features/monitor/services/monitorService';
import type { Network } from '@/features/monitor/types/monitor.types';
import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS, MONITOR_ENDPOINTS } from '@/services/api/endpoints';
import { directApiUrl } from '@/services/api/directUrl';
import { markTone, matchesFilter, networkStatus, type NetworkFilter } from './networkStatus';
import './MonitorPage.css';
import { CreateNetworkModal } from '@/components/monitor/CreateNetworkModal/CreateNetworkModal';
import { EditNetworkModal } from '@/components/monitor/EditNetworkModal/EditNetworkModal';
import { ImportNetworkDrawer } from '@/components/monitor/ImportNetworkDrawer/ImportNetworkDrawer';
import { describeImport } from '@/components/monitor/ImportNetworkDrawer/describeImport';
import { ArrowDownToLineIcon, EllipsisIcon, PlusIcon, WorkflowIcon } from 'lucide-react';

const POLL_MS = 30_000;

const FILTERS: { key: NetworkFilter; label: string }[] = [
  { key: 'all', label: 'All' },
  { key: 'review', label: 'Needs review' },
  { key: 'empty', label: 'No captures' },
];

export const MonitorPage = () => {
  const navigate = useNavigate();
  const [networks, setNetworks] = useState<Network[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showCreate, setShowCreate] = useState(false);
  const [showImport, setShowImport] = useState(false);
  const [imported, setImported] = useState<{ id: string; text: string } | null>(null);
  const create = usePermission('NETWORK_CREATE');
  const rename = usePermission('NETWORK_SETTINGS');
  const remove = usePermission('NETWORK_DELETE');
  const exportPackets = usePermission('EXPORT_PACKETS');
  const addCaptures = usePermission('NETWORK_CAPTURES');
  const [editNetwork, setEditNetwork] = useState<Network | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deleting, setDeleting] = useState(false);
  const [lastUpdated, setLastUpdated] = useState<Date | null>(null);
  const [filter, setFilter] = useState<NetworkFilter>('all');
  const [query, setQuery] = useState('');
  const [deviceCounts, setDeviceCounts] = useState<Record<string, number>>({});

  const loadNetworks = (showSpinner = false) => {
    if (showSpinner) setLoading(true);
    monitorService
      .listNetworks()
      .then(nets => {
        setNetworks(nets);
        setLastUpdated(new Date());
      })
      .catch(() => setError('Failed to load networks.'))
      .finally(() => {
        if (showSpinner) setLoading(false);
      });
  };

  useEffect(() => {
    loadNetworks(true);
    const interval = setInterval(() => loadNetworks(false), POLL_MS);
    return () => clearInterval(interval);
  }, []);

  // Device totals, one small request per network with captures.
  const withCaptures = networks
    .filter(n => n.snapshotCount > 0)
    .map(n => n.id)
    .join(',');
  useEffect(() => {
    if (!withCaptures) return;
    let alive = true;
    Promise.all(
      withCaptures.split(',').map(id =>
        apiClient
          .get<{ all: number }>(API_ENDPOINTS.NETWORK_DEVICE_COUNTS(id))
          .then(r => [id, r.data.all] as const)
          .catch(() => null)
      )
    ).then(rows => {
      if (!alive) return;
      setDeviceCounts(
        Object.fromEntries(rows.filter((r): r is readonly [string, number] => r != null))
      );
    });
    return () => {
      alive = false;
    };
  }, [withCaptures]);

  const handleCreate = async (name: string, description: string) => {
    const network = await monitorService.createNetwork(name, description);
    setNetworks(prev => [network, ...prev]);
  };

  const handleUpdate = async (name: string, description: string) => {
    if (!editNetwork) return;
    const updated = await monitorService.updateNetwork(
      editNetwork.id,
      name,
      description,
      editNetwork.editVersion
    );
    setNetworks(prev => prev.map(n => (n.id === updated.id ? updated : n)));
    setEditNetwork(null);
  };

  const handleDelete = async (id: string) => {
    setDeleting(true);
    try {
      await monitorService.deleteNetwork(id);
      setNetworks(prev => prev.filter(n => n.id !== id));
      setConfirmDeleteId(null);
    } catch {
      setError('Failed to delete network.');
    } finally {
      setDeleting(false);
    }
  };

  const shown = networks.filter(
    n => matchesFilter(n, filter) && n.name.toLowerCase().includes(query.trim().toLowerCase())
  );
  const count = (f: NetworkFilter) => networks.filter(n => matchesFilter(n, f)).length;

  return (
    <div className="mx-auto w-full max-w-screen-xl px-3 py-6 monitor-page">
      <div className="flex justify-between items-end mb-4 flex-wrap gap-4">
        <div>
          <h1 className="monitor-title">Monitored networks</h1>
          <p className="text-muted-foreground mb-0">
            Captures of the same network over time, each compared with the one before.
          </p>
        </div>
        <div className="flex items-center">
          <Button
            variant="outline"
            type="button"
            className="mr-2"
            onClick={() => setShowImport(true)}
            disabled={!create.allowed}
          >
            <ArrowDownToLineIcon aria-hidden="true" className="mr-1" />
            Import
          </Button>
          <Button type="button" onClick={() => setShowCreate(true)} disabled={!create.allowed}>
            <PlusIcon aria-hidden="true" className="mr-1" />
            New network
          </Button>
          <PermissionLock action="NETWORK_CREATE" />
        </div>
      </div>

      {error && (
        <Alert variant="danger" dismissible onClose={() => setError(null)}>
          {error}
        </Alert>
      )}
      {imported && (
        <Alert variant="success" dismissible onClose={() => setImported(null)}>
          {imported.text} <Link to={`/monitor/${imported.id}`}>Open it</Link>
        </Alert>
      )}
      <ImportNetworkDrawer
        show={showImport}
        onHide={() => setShowImport(false)}
        onImported={result => {
          setShowImport(false);
          const skipped = result.skipped.length ? ` Left out: ${result.skipped.join('; ')}.` : '';
          setImported({
            id: result.networkId,
            text: `Imported “${result.name}” with ${describeImport(result)}.${skipped}`,
          });
          loadNetworks();
        }}
      />

      {loading ? (
        <div className="text-center py-12">
          <Spinner animation="border" className="text-primary" />
        </div>
      ) : networks.length === 0 ? (
        <div className="text-center py-12 text-muted-foreground">
          <WorkflowIcon aria-hidden="true" className="text-5xl font-light block mx-auto mb-4" />
          <h2 className="h5">No networks yet</h2>
          <p>
            A network collects captures of the same place over time. TracePcap compares each one
            with the last and flags what changed.
          </p>
          <Button type="button" onClick={() => setShowCreate(true)}>
            <PlusIcon aria-hidden="true" className="mr-1" />
            Create your first network
          </Button>
        </div>
      ) : (
        <>
          <div className="monitor-toolbar">
            <div role="group" aria-label="Show" className="flex gap-2 flex-wrap">
              {FILTERS.map(f => (
                <button
                  key={f.key}
                  type="button"
                  className={`monitor-chip${filter === f.key ? ' active' : ''}`}
                  aria-pressed={filter === f.key}
                  onClick={() => setFilter(f.key)}
                >
                  {f.label} {count(f.key)}
                </button>
              ))}
            </div>
            <Input
              type="search"
              className="h-8 text-sm monitor-search"
              placeholder="Search networks"
              aria-label="Search networks"
              value={query}
              onChange={e => setQuery(e.target.value)}
            />
          </div>

          <div className="monitor-table-card [box-shadow:0_1px_2px_rgba(16,_24,_40,_0.06),_0_1px_3px_rgba(16,_24,_40,_0.04)] bg-(--tp-surface) border border-(--tp-card-border) rounded-[14px] overflow-hidden">
            {/* relative: the header's sr-only label is absolute, and would widen the page (#348). */}
            <div className="overflow-x-auto relative">
              <table className="data-table align-middle mb-0 monitor-table">
                <thead>
                  <tr>
                    <th scope="col">Network</th>
                    <th scope="col">Status</th>
                    <th scope="col">Captures</th>
                    <th scope="col">Last capture</th>
                    <th scope="col">Devices</th>
                    <th scope="col">
                      <span className="sr-only">Actions</span>
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map(n => {
                    const st = networkStatus(n);
                    const caps = n.captures ?? [];
                    const last = caps[caps.length - 1];
                    return (
                      <tr
                        key={n.id}
                        className="monitor-row"
                        onClick={e => {
                          // The whole row opens the network; its own buttons and links still act alone.
                          // Clicks in its portalled menu and dialogs bubble here through React, but
                          // aren't inside the row's DOM.
                          const target = e.target as HTMLElement;
                          if (!e.currentTarget.contains(target) || target.closest('a, button'))
                            return;
                          navigate(`/monitor/${n.id}`);
                        }}
                      >
                        <td>
                          <Link
                            to={`/monitor/${n.id}`}
                            className="monitor-name font-semibold text-[1rem] text-(--tp-text) no-underline hover:underline"
                          >
                            {n.name}
                          </Link>
                          {n.description && (
                            <div className="text-sm text-muted-foreground">{n.description}</div>
                          )}
                        </td>
                        <td>
                          <span
                            className={`monitor-pill inline-flex items-center h-6 py-0 px-2.5 rounded-[12px] text-[0.75rem] font-semibold whitespace-nowrap monitor-pill-${st.key}`}
                          >
                            {st.label}
                          </span>
                        </td>
                        <td>
                          {caps.length === 0 ? (
                            <span className="text-sm text-muted-foreground">None</span>
                          ) : (
                            <span
                              className="monitor-track"
                              aria-label={`${caps.length} capture${caps.length === 1 ? '' : 's'}`}
                            >
                              {caps.slice(-12).map(m => (
                                <span
                                  key={m.snapshotId}
                                  className={`monitor-dot monitor-dot-${markTone(m)}`}
                                  aria-hidden="true"
                                />
                              ))}
                              <span className="text-sm text-muted-foreground ml-1">
                                {caps.length}
                              </span>
                            </span>
                          )}
                        </td>
                        <td>
                          {last ? (
                            <>
                              <div>{last.capturedAt ? formatDate(last.capturedAt) : '—'}</div>
                              <div className="text-sm text-muted-foreground truncate monitor-file max-w-55">
                                {last.fileName}
                              </div>
                            </>
                          ) : (
                            <span className="text-muted-foreground">Never</span>
                          )}
                        </td>
                        <td className="monitor-num tabular-nums">
                          {deviceCounts[n.id] ?? (caps.length === 0 ? 0 : '…')}
                        </td>
                        <td className="text-right whitespace-nowrap">
                          {st.to.includes('add=1') && !addCaptures.allowed ? (
                            <Button variant="outline" size="sm" disabled>
                              {st.action}
                            </Button>
                          ) : (
                            <Link
                              to={st.to}
                              className={buttonVariants({
                                variant:
                                  st.key === 'review' || st.key === 'critical'
                                    ? 'default'
                                    : 'outline',
                                size: 'sm',
                              })}
                            >
                              {st.action}
                            </Link>
                          )}
                          {addCaptures.allowed &&
                            (st.key === 'review' ||
                              st.key === 'critical' ||
                              st.key === 'clear') && (
                              <Link
                                to={`/monitor/${n.id}?add=1`}
                                className={cn(
                                  buttonVariants({ variant: 'outline', size: 'sm' }),
                                  'ml-2'
                                )}
                              >
                                Add a capture
                              </Link>
                            )}
                          <DropdownMenu>
                            <DropdownMenuTrigger asChild>
                              <Button
                                variant="outline"
                                size="sm"
                                className="monitor-more"
                                id={`network-more-${n.id}`}
                                aria-label={`More for ${n.name}`}
                              >
                                <EllipsisIcon aria-hidden="true" />
                              </Button>
                            </DropdownMenuTrigger>
                            <DropdownMenuContent align="end">
                              <DropdownMenuItem
                                onSelect={() => setEditNetwork(n)}
                                disabled={!rename.allowed}
                              >
                                Rename
                              </DropdownMenuItem>
                              <DropdownMenuItem
                                onSelect={() =>
                                  monitorService
                                    .exportNetwork(n.id, n.name)
                                    .catch(() => setError(`“${n.name}” couldn't be exported.`))
                                }
                                className="flex-col items-start gap-0.5"
                              >
                                Export bundle
                                <span className="block text-sm text-muted-foreground">
                                  To import on another TracePcap
                                </span>
                              </DropdownMenuItem>
                              <DropdownMenuItem
                                asChild
                                disabled={!exportPackets.allowed}
                                className="flex-col items-start gap-0.5"
                              >
                                <a
                                  href={directApiUrl(
                                    MONITOR_ENDPOINTS.NETWORK_BUNDLE_ARCHIVE(n.id)
                                  )}
                                  download
                                >
                                  Export with captures
                                  <span className="block text-sm text-muted-foreground">
                                    {exportPackets.allowed
                                      ? 'A .tar with every capture in it'
                                      : "Your roles can't export packets"}
                                  </span>
                                </a>
                              </DropdownMenuItem>
                              <DropdownMenuItem
                                className={cn(
                                  'flex-col items-start gap-0.5',
                                  remove.allowed && 'text-destructive'
                                )}
                                disabled={!remove.allowed}
                                onSelect={() => setConfirmDeleteId(n.id)}
                              >
                                Delete
                                {!remove.allowed && (
                                  <span className="block text-sm text-muted-foreground">
                                    Your roles can't delete networks
                                  </span>
                                )}
                              </DropdownMenuItem>
                            </DropdownMenuContent>
                          </DropdownMenu>
                        </td>
                      </tr>
                    );
                  })}
                  {shown.length === 0 && (
                    <tr>
                      <td colSpan={6} className="text-center text-muted-foreground py-6">
                        No networks match.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
          <div
            className="monitor-legend flex flex-wrap gap-y-2 gap-x-4.5 mt-3 text-[0.78rem] text-(--tp-text-muted)"
            aria-label="Capture colours"
          >
            <span>
              <span className="monitor-dot monitor-dot-baseline" aria-hidden="true" />
              Baseline
            </span>
            <span>
              <span className="monitor-dot monitor-dot-none" aria-hidden="true" />
              No changes
            </span>
            <span>
              <span className="monitor-dot monitor-dot-warning" aria-hidden="true" />
              Changes
            </span>
            <span>
              <span className="monitor-dot monitor-dot-critical" aria-hidden="true" />
              Critical change
            </span>
            {lastUpdated && <span className="ml-auto">Updated {formatClock(lastUpdated)}</span>}
          </div>
        </>
      )}

      <CreateNetworkModal
        show={showCreate}
        onHide={() => setShowCreate(false)}
        onCreate={handleCreate}
      />

      <EditNetworkModal
        show={!!editNetwork}
        onHide={() => setEditNetwork(null)}
        initialName={editNetwork?.name ?? ''}
        initialDescription={editNetwork?.description ?? null}
        onSave={handleUpdate}
      />

      <Dialog
        open={!!confirmDeleteId}
        onOpenChange={open => {
          if (!open) setConfirmDeleteId(null);
        }}
      >
        <DialogContent aria-describedby={undefined}>
          <DialogHeader>
            <DialogTitle>Delete Network</DialogTitle>
          </DialogHeader>
          <div>
            <p className="mb-0">
              Are you sure you want to delete{' '}
              <strong>{networks.find(n => n.id === confirmDeleteId)?.name}</strong>? The original
              PCAP files will not be deleted.
            </p>
          </div>
          <DialogFooter>
            <Button
              variant="outline"
              type="button"
              onClick={() => setConfirmDeleteId(null)}
              disabled={deleting}
            >
              Cancel
            </Button>
            <Button
              variant="outline"
              type="button"
              onClick={() => confirmDeleteId && handleDelete(confirmDeleteId)}
              disabled={deleting}
              className="text-destructive"
            >
              {deleting ? <Spinner animation="border" size="sm" className="mr-1" /> : null}
              Delete
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
};
