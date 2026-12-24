import { useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Badge, badgeVariants } from '@/components/ui/badge';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { NativeSelect } from '@/components/ui/native-select';
import { Spinner } from '@components/common/Spinner/Spinner';
import { Pagination } from '@components/common/Pagination/Pagination';
import { SubnetDiagramModal } from '@components/monitor/SubnetDiagramModal/SubnetDiagramModal';
import { SubnetDetailModal } from '@components/monitor/SubnetsPanel/SubnetDetailModal';
import { subnetService } from '@/features/subnets/services/subnetService';
import { networkAddressService } from '@/features/networkAddress/networkAddressService';
import type { SubnetDefinition, SubnetOverlapWarning } from '@/features/subnets/types/subnet.types';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import { cn } from '@/lib/utils';
import {
  LayersIcon,
  NetworkIcon,
  PlusIcon,
  SearchIcon,
  Trash2Icon,
  TriangleAlertIcon,
  WorkflowIcon,
} from 'lucide-react';

interface SubnetsPanelProps {
  networkId: string;
  subnets: SubnetDefinition[];
  snapshots: NetworkSnapshot[];
  onSaved: (subnet: SubnetDefinition) => void;
  onDeleted: (id: number) => void;
  /** Reloads the list, e.g. after reverting brings the default's entry back. */
  onChanged?: () => void;
}

/** A subnet's identity: its CIDR, and which network sharing the range it's for (#462). */
function subnetKey(s: { cidr: string; segmentKey?: string | null }): string {
  return `${s.cidr}|${s.segmentKey ?? ''}`;
}

export const SubnetsPanel = ({
  networkId,
  subnets,
  snapshots,
  onSaved,
  onDeleted,
  onChanged,
}: SubnetsPanelProps) => {
  const [showAddForm, setShowAddForm] = useState(false);
  const [addCidr, setAddCidr] = useState('');
  const [addLabel, setAddLabel] = useState('');
  const [addDesc, setAddDesc] = useState('');
  const [addSaving, setAddSaving] = useState(false);

  const [detailSubnet, setDetailSubnet] = useState<SubnetDefinition | null>(null);

  const [deletingId, setDeletingId] = useState<number | null>(null);
  const [diagramSubnet, setDiagramSubnet] = useState<SubnetDefinition | null>(null);
  const [diagramDefaultSnapId, setDiagramDefaultSnapId] = useState<string | undefined>(undefined);

  const [detectSnapshotId, setDetectSnapshotId] = useState('');
  const [detecting, setDetecting] = useState(false);
  const [candidates, setCandidates] = useState<SubnetDefinition[]>([]);
  const [savingCidr, setSavingCidr] = useState<string | null>(null);

  const [subnetsPage, setSubnetsPage] = useState(1);
  const [candidatesPage, setCandidatesPage] = useState(1);
  const PAGE_SIZE = 10;

  // Overlap warnings keyed by subnet id (gateway IP answered by >1 MAC → possible overlapping nets).
  const [overlaps, setOverlaps] = useState<Record<number, SubnetOverlapWarning>>({});
  // Stable signature of the subnet definitions so overlap badges refetch on any add/delete/CIDR
  // edit — but not on every re-render (a raw `subnets` dep would loop, the array is a new ref each time).
  const subnetsKey = subnets.map(s => `${s.id}:${s.cidr}`).join(',');

  useEffect(() => {
    let active = true;
    if (snapshots.length === 0) {
      setOverlaps({});
      return;
    }
    subnetService
      .overlaps(networkId)
      .then(ws => {
        if (active) setOverlaps(Object.fromEntries(ws.map(w => [w.subnetId, w])));
      })
      .catch(() => {
        if (active) setOverlaps({});
      });
    return () => {
      active = false;
    };
  }, [networkId, snapshots.length, subnetsKey]);

  const sortedSnapshots = [...snapshots].sort((a, b) => a.snapshotOrder - b.snapshotOrder);

  const subnetsTotalPages = Math.ceil(subnets.length / PAGE_SIZE);
  const visibleSubnets = subnets.slice((subnetsPage - 1) * PAGE_SIZE, subnetsPage * PAGE_SIZE);
  const candidatesTotalPages = Math.ceil(candidates.length / PAGE_SIZE);
  const visibleCandidates = candidates.slice(
    (candidatesPage - 1) * PAGE_SIZE,
    candidatesPage * PAGE_SIZE
  );

  // Keep pages in range as subnets/candidates are added or removed.
  useEffect(() => {
    if (subnetsPage > subnetsTotalPages && subnetsTotalPages > 0) setSubnetsPage(subnetsTotalPages);
  }, [subnetsPage, subnetsTotalPages]);
  useEffect(() => {
    if (candidatesPage > candidatesTotalPages && candidatesTotalPages > 0)
      setCandidatesPage(candidatesTotalPages);
  }, [candidatesPage, candidatesTotalPages]);

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!addCidr.trim()) return;
    setAddSaving(true);
    try {
      // Edits here are this network's own entries (#915 phase 4); the shared default is edited in
      // the System console.
      const saved = await networkAddressService.put(networkId, 'subnets', {
        cidr: addCidr.trim(),
        label: addLabel.trim() || null,
        description: addDesc.trim() || null,
      });
      onSaved(saved as unknown as SubnetDefinition);
      setAddCidr('');
      setAddLabel('');
      setAddDesc('');
      setShowAddForm(false);
    } finally {
      setAddSaving(false);
    }
  };

  /**
   * In a network, removing a subnet acts on this network only: the default's subnet is hidden
   * here, and the network's own entry is removed (bringing back the default's, if it has one).
   */
  const handleDelete = async (subnet: SubnetDefinition) => {
    if (subnet.id === null) return;
    const id = subnet.id;
    setDeletingId(id);
    try {
      if (subnet.scope === 'network') {
        await networkAddressService.revert(networkId, 'subnets', id);
      } else {
        await networkAddressService.put(networkId, 'subnets', { cidr: subnet.cidr, hidden: true });
      }
      onDeleted(id);
      onChanged?.();
    } finally {
      setDeletingId(null);
    }
  };

  const handleDetect = async () => {
    if (!detectSnapshotId) return;
    const snap = snapshots.find(s => s.id === detectSnapshotId);
    if (!snap) return;
    setDetecting(true);
    setCandidates([]);
    try {
      const results = await subnetService.detect(snap.fileId);
      const savedCidrs = new Set(subnets.map(subnetKey));
      setCandidates(results.filter(c => !savedCidrs.has(subnetKey(c))));
    } finally {
      setDetecting(false);
    }
  };

  const handleDetectNetwork = async () => {
    setDetecting(true);
    setCandidates([]);
    try {
      const results = await subnetService.detectFromNetwork(networkId);
      const savedCidrs = new Set(subnets.map(subnetKey));
      setCandidates(results.filter(c => !savedCidrs.has(subnetKey(c))));
    } finally {
      setDetecting(false);
    }
  };

  const handleSaveCandidate = async (candidate: SubnetDefinition) => {
    setSavingCidr(subnetKey(candidate));
    try {
      const saved = await networkAddressService.put(networkId, 'subnets', {
        cidr: candidate.cidr,
        label: candidate.label ?? null,
        description: candidate.description ?? null,
        segmentKey: candidate.segmentKey ?? null,
        segmentLabel: candidate.segmentLabel ?? null,
      });
      onSaved(saved as unknown as SubnetDefinition);
      setCandidates(prev => prev.filter(c => subnetKey(c) !== subnetKey(candidate)));
    } finally {
      setSavingCidr(null);
    }
  };

  return (
    <>
      <div>
        {/* Saved subnets table */}
        {subnets.length > 0 && (
          <div className="border rounded overflow-hidden mb-4">
            <table className="data-table data-table-sm data-table-hover align-middle mb-0">
              <thead>
                <tr>
                  <th className="text-muted-foreground font-normal">CIDR</th>
                  <th className="text-muted-foreground font-normal">Label</th>
                  <th className="text-muted-foreground font-normal">Description</th>
                  <th className="text-muted-foreground font-normal">Source</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {visibleSubnets.map(subnet => {
                  const warning = subnet.id !== null ? overlaps[subnet.id] : undefined;
                  return (
                    <tr
                      key={subnet.id}
                      onClick={() => setDetailSubnet(subnet)}
                      style={{ cursor: 'pointer' }}
                      title="Open subnet details"
                    >
                      <td className="text-sm">
                        <span className="font-mono">{subnet.cidr}</span>
                        {subnet.segmentLabel && (
                          <div className="text-muted-foreground">on {subnet.segmentLabel}</div>
                        )}
                      </td>
                      <td className="text-sm">
                        <div className="flex items-center gap-1">
                          {subnet.label || <span className="text-muted-foreground italic">—</span>}
                          {subnet.scope === 'network' && (
                            <Badge variant="primary" style={{ fontSize: '0.6rem' }}>
                              {subnet.overridesDefault ? 'overridden here' : 'this network'}
                            </Badge>
                          )}
                          {subnet.staleSince && (
                            <Badge
                              variant="warning"
                              style={{ fontSize: '0.6rem' }}
                              title="Composition drifted since this label was set — open to review"
                            >
                              <TriangleAlertIcon className="mr-1" aria-hidden="true" />
                              Stale
                            </Badge>
                          )}
                          {warning && (
                            <Badge
                              variant="danger"
                              style={{ fontSize: '0.6rem' }}
                              title={`${warning.conflictingIp} is claimed by ${warning.macs.length} MACs — this CIDR may be two overlapping networks. Open for details.`}
                            >
                              <WorkflowIcon className="mr-1" aria-hidden="true" />
                              Overlap?
                            </Badge>
                          )}
                        </div>
                      </td>
                      <td className="text-sm text-muted-foreground">{subnet.description || '—'}</td>
                      <td>
                        <span
                          className={cn(
                            badgeVariants({ variant: 'secondary' }),
                            `${subnet.source === 'AUTO' ? 'bg-info text-dark' : 'bg-secondary'}`
                          )}
                          style={{ fontSize: '0.65rem' }}
                        >
                          {subnet.source === 'AUTO' ? 'Detected' : 'Manual'}
                        </span>
                      </td>
                      <td onClick={e => e.stopPropagation()}>
                        <div className="flex gap-1">
                          {snapshots.length > 0 && (
                            <Button
                              variant="outline"
                              size="sm"
                              title="View network diagram for this subnet"
                              onClick={() => {
                                setDiagramDefaultSnapId(undefined);
                                setDiagramSubnet(subnet);
                              }}
                            >
                              <NetworkIcon aria-hidden="true" />
                            </Button>
                          )}
                          <Button
                            variant="outline"
                            size="sm"
                            aria-label={
                              subnet.scope !== 'network'
                                ? `Hide ${subnet.cidr} in this network`
                                : subnet.overridesDefault
                                  ? `Revert ${subnet.cidr} to the default`
                                  : `Remove ${subnet.cidr}`
                            }
                            onClick={() => handleDelete(subnet)}
                            disabled={deletingId === subnet.id}
                            className="text-destructive"
                          >
                            {deletingId === subnet.id ? (
                              <Spinner animation="border" size="sm" />
                            ) : (
                              <Trash2Icon aria-hidden="true" />
                            )}
                          </Button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
            {subnetsTotalPages > 1 && (
              <Pagination
                currentPage={subnetsPage}
                totalPages={subnetsTotalPages}
                totalItems={subnets.length}
                pageSize={PAGE_SIZE}
                onPageChange={setSubnetsPage}
                showPageSizeSelector={false}
              />
            )}
          </div>
        )}

        {subnets.length === 0 && !showAddForm && candidates.length === 0 && (
          <p className="text-muted-foreground text-sm mb-4">
            No subnets defined. Add manually or detect from a snapshot.
          </p>
        )}

        {/* Detection candidates */}
        {candidates.length > 0 && (
          <div className="mb-4">
            <p className="text-sm font-semibold mb-2">
              <SearchIcon className="mr-1" aria-hidden="true" />
              Detected subnets — click Save to add:
            </p>
            <div className="border rounded overflow-hidden">
              <table className="data-table data-table-sm data-table-hover align-middle mb-0">
                <thead>
                  <tr>
                    <th className="text-muted-foreground font-normal">CIDR</th>
                    <th className="text-muted-foreground font-normal">Hosts</th>
                    <th className="text-muted-foreground font-normal">Density</th>
                    <th className="text-muted-foreground font-normal">Consistency</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {visibleCandidates.map(c => (
                    <tr key={subnetKey(c)}>
                      <td className="text-sm">
                        <span className="font-mono">{c.cidr}</span>
                        {c.segmentLabel && (
                          <div className="text-muted-foreground">on {c.segmentLabel}</div>
                        )}
                      </td>
                      <td className="text-sm text-muted-foreground">{c.hostCount ?? '—'}</td>
                      <td className="text-sm text-muted-foreground">
                        {c.densityScore != null ? <>{(c.densityScore * 100).toFixed(1)}%</> : '—'}
                      </td>
                      <td className="text-sm">
                        {c.snapshotsSeen != null && c.totalSnapshots != null ? (
                          <span
                            className={cn(
                              badgeVariants({ variant: 'secondary' }),
                              `${c.snapshotsSeen === c.totalSnapshots ? 'bg-success' : c.snapshotsSeen === 1 ? 'bg-warning text-dark' : 'bg-secondary'}`
                            )}
                            style={{ fontSize: '0.65rem' }}
                          >
                            {c.snapshotsSeen}/{c.totalSnapshots} snapshots
                          </span>
                        ) : (
                          '—'
                        )}
                      </td>
                      <td>
                        <div className="flex gap-1">
                          <Button
                            variant="outline"
                            size="sm"
                            title="View network diagram"
                            onClick={() => {
                              setDiagramDefaultSnapId(detectSnapshotId || undefined);
                              setDiagramSubnet(c);
                            }}
                          >
                            <NetworkIcon aria-hidden="true" />
                          </Button>
                          <Button
                            variant="outline"
                            size="sm"
                            onClick={() => handleSaveCandidate(c)}
                            disabled={savingCidr === subnetKey(c)}
                          >
                            {savingCidr === subnetKey(c) ? (
                              <Spinner animation="border" size="sm" />
                            ) : (
                              <>
                                <PlusIcon className="mr-1" aria-hidden="true" />
                                Save
                              </>
                            )}
                          </Button>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {candidatesTotalPages > 1 && (
              <Pagination
                currentPage={candidatesPage}
                totalPages={candidatesTotalPages}
                totalItems={candidates.length}
                pageSize={PAGE_SIZE}
                onPageChange={setCandidatesPage}
                showPageSizeSelector={false}
              />
            )}
          </div>
        )}

        {/* Action row: detect + add manually */}
        <div className="flex gap-2 flex-wrap items-center">
          {snapshots.length > 0 && (
            <div className="flex gap-2 items-center flex-wrap">
              <Button
                variant="outline"
                size="sm"
                onClick={handleDetectNetwork}
                disabled={detecting}
                title="Scan all snapshots and score subnets by consistency across captures"
              >
                {detecting ? (
                  <>
                    <Spinner animation="border" size="sm" className="mr-1" />
                    Detecting…
                  </>
                ) : (
                  <>
                    <LayersIcon className="mr-1" aria-hidden="true" />
                    Scan All Snapshots
                  </>
                )}
              </Button>
              <span className="text-muted-foreground text-sm">or scan one:</span>
              <NativeSelect
                size="sm"
                style={{ width: 'auto', minWidth: 200 }}
                value={detectSnapshotId}
                onChange={e => setDetectSnapshotId(e.target.value)}
              >
                <option value="">Select snapshot…</option>
                {sortedSnapshots.map((s, i) => (
                  <option key={s.id} value={s.id}>
                    {i + 1}. {s.fileName}
                  </option>
                ))}
              </NativeSelect>
              <Button
                variant="outline"
                size="sm"
                onClick={handleDetect}
                disabled={!detectSnapshotId || detecting}
              >
                {detecting ? (
                  <>
                    <Spinner animation="border" size="sm" className="mr-1" />
                    Detecting…
                  </>
                ) : (
                  <>
                    <SearchIcon className="mr-1" aria-hidden="true" />
                    Detect
                  </>
                )}
              </Button>
            </div>
          )}

          {!showAddForm && (
            <Button variant="outline" size="sm" onClick={() => setShowAddForm(true)}>
              <PlusIcon className="mr-1" aria-hidden="true" />
              Add Manually
            </Button>
          )}
        </div>

        {/* Add form */}
        {showAddForm && (
          <form onSubmit={handleAdd} className="border rounded p-4 bg-muted mt-4">
            <p className="text-sm text-muted-foreground mb-2">
              Adds to this network only. Subnets for every network are set in Settings › Address
              defaults.
            </p>
            <div className="grid grid-cols-12 gap-2">
              <div className="col-span-12 sm:col-span-4">
                <Label className="text-sm font-semibold">
                  CIDR <span className="text-destructive">*</span>
                </Label>
                <Input
                  type="text"
                  placeholder="e.g. 10.0.0.0/16"
                  value={addCidr}
                  onChange={e => setAddCidr(e.target.value)}
                  required
                  className="h-8 text-sm"
                />
              </div>
              <div className="col-span-12 sm:col-span-4">
                <Label className="text-sm font-semibold">Label</Label>
                <Input
                  type="text"
                  placeholder="e.g. Corporate LAN"
                  value={addLabel}
                  onChange={e => setAddLabel(e.target.value)}
                  className="h-8 text-sm"
                />
              </div>
              <div className="col-span-12 sm:col-span-4">
                <Label className="text-sm font-semibold">Description</Label>
                <Input
                  type="text"
                  placeholder="Optional"
                  value={addDesc}
                  onChange={e => setAddDesc(e.target.value)}
                  className="h-8 text-sm"
                />
              </div>
            </div>
            <div className="flex gap-2 mt-4">
              <Button size="sm" type="submit" disabled={addSaving || !addCidr.trim()}>
                {addSaving ? <Spinner animation="border" size="sm" className="mr-1" /> : null}
                Save
              </Button>
              <Button
                variant="secondary"
                size="sm"
                onClick={() => {
                  setShowAddForm(false);
                  setAddCidr('');
                  setAddLabel('');
                  setAddDesc('');
                }}
                disabled={addSaving}
              >
                Cancel
              </Button>
            </div>
          </form>
        )}
      </div>

      {diagramSubnet && (
        <SubnetDiagramModal
          subnet={diagramSubnet}
          snapshots={snapshots}
          onHide={() => setDiagramSubnet(null)}
          defaultSnapId={diagramDefaultSnapId}
        />
      )}

      {detailSubnet && (
        <SubnetDetailModal
          subnet={detailSubnet}
          networkId={networkId}
          snapshots={snapshots}
          overlap={detailSubnet.id !== null ? (overlaps[detailSubnet.id] ?? null) : null}
          onClose={() => setDetailSubnet(null)}
        />
      )}
    </>
  );
};
