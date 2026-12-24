import { useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import {
  Table,
  TableHeader,
  TableBody,
  TableRow,
  TableHead,
  TableCell,
} from '@/components/ui/table';
import { Spinner } from '@components/common/Spinner/Spinner';
import { SubnetSnapshotEditModal } from '@components/monitor/SubnetsPanel/SubnetSnapshotEditModal';
import { hashBadgeStyle } from '@components/common/EntityDetailModal/format';
import { subnetService } from '@/features/subnets/services/subnetService';
import type { SubnetCompositionHistoryEntry } from '@/features/subnets/types/subnet.types';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import { HistoryIcon, PencilIcon, TriangleAlertIcon } from 'lucide-react';

interface SubnetSnapshotHistoryProps {
  subnetId: number;
  cidr: string;
  networkId: string;
  snapshots: NetworkSnapshot[];
}

/**
 * Per-snapshot composition + label history for a subnet — the analog of the IP/DEVICE Snapshot
 * History. Each row shows the subnet's member count and dominant device types / protocols for that
 * snapshot, plus its per-snapshot label (a subnet override) which can be edited inline via a modal.
 */
export function SubnetSnapshotHistory({
  subnetId,
  cidr,
  networkId,
  snapshots,
}: SubnetSnapshotHistoryProps) {
  const [rows, setRows] = useState<SubnetCompositionHistoryEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(false);
  const [editSnap, setEditSnap] = useState<NetworkSnapshot | null>(null);
  // Per-snapshot override for this CIDR, keyed by snapshot id. Seeded from the parent's snapshots and
  // updated locally on save (the parent's prop only refreshes on its next poll). `inherited` marks a
  // label carried forward from an earlier snapshot rather than set directly here.
  type OverrideView = { label: string | null; inherited: boolean };
  const [overrides, setOverrides] = useState<Record<string, OverrideView>>(() =>
    Object.fromEntries(
      snapshots.map(s => {
        const o = s.subnetOverrides?.find(ov => ov.cidr === cidr);
        return [s.id, { label: o?.label ?? null, inherited: o?.inherited ?? false }];
      })
    )
  );

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError(false);
    subnetService
      .history(subnetId, networkId)
      .then(r => {
        if (active) setRows(r);
      })
      .catch(() => {
        if (active) {
          setRows([]);
          setError(true);
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [subnetId, networkId]);

  const overrideFor = (snapshotId: string): OverrideView =>
    overrides[snapshotId] ?? { label: null, inherited: false };

  return (
    <div className="mt-4">
      <h6 className="text-muted-foreground font-semibold mb-2">
        <HistoryIcon className="mr-1" aria-hidden="true" />
        Snapshot History
      </h6>
      {loading && (
        <div className="text-muted-foreground text-sm py-2">
          <Spinner size="sm" className="mr-2" />
          Loading…
        </div>
      )}
      {!loading && error && (
        <p className="text-destructive text-sm mb-0">
          <TriangleAlertIcon className="mr-1" aria-hidden="true" />
          Failed to load snapshot history.
        </p>
      )}
      {!loading && !error && rows.length === 0 && (
        <p className="text-muted-foreground text-sm italic mb-0">Not seen in any snapshots.</p>
      )}
      {!loading && rows.length > 0 && (
        <div className="rounded border overflow-hidden">
          <Table className="mb-0">
            <TableHeader className="bg-muted/50" style={{ fontSize: '0.8rem' }}>
              <TableRow>
                <TableHead className="text-muted-foreground font-normal">#</TableHead>
                <TableHead className="text-muted-foreground font-normal">Snapshot</TableHead>
                <TableHead className="text-muted-foreground font-normal">Members</TableHead>
                <TableHead className="text-muted-foreground font-normal">Device Types</TableHead>
                <TableHead className="text-muted-foreground font-normal">Protocols</TableHead>
                <TableHead className="text-muted-foreground font-normal">Label</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map(r => {
                const snap = snapshots.find(s => s.id === r.snapshotId);
                const ov = overrideFor(r.snapshotId);
                return (
                  <TableRow key={r.snapshotId}>
                    <TableCell>
                      <small className="text-muted-foreground">{r.snapshotOrder + 1}</small>
                    </TableCell>
                    <TableCell>
                      <small
                        className="text-muted-foreground break-words"
                        style={{ fontSize: '0.72rem' }}
                      >
                        {r.fileName}
                      </small>
                    </TableCell>
                    <TableCell>
                      <small>{r.memberCount}</small>
                    </TableCell>
                    <TableCell>
                      {r.deviceTypes.length === 0 ? (
                        <small className="text-muted-foreground">—</small>
                      ) : (
                        <div className="flex flex-wrap gap-1">
                          {r.deviceTypes.map((d, i) => (
                            <Badge
                              key={`dt-${d}-${i}`}
                              style={{ fontSize: '0.65rem', fontWeight: 400, ...hashBadgeStyle(d) }}
                            >
                              {d}
                            </Badge>
                          ))}
                        </div>
                      )}
                    </TableCell>
                    <TableCell>
                      {r.protocols.length === 0 ? (
                        <small className="text-muted-foreground">—</small>
                      ) : (
                        <div className="flex flex-wrap gap-1">
                          {r.protocols.map((p, i) => (
                            <Badge
                              key={`p-${p}-${i}`}
                              style={{ fontSize: '0.65rem', fontWeight: 400, ...hashBadgeStyle(p) }}
                            >
                              {p}
                            </Badge>
                          ))}
                        </div>
                      )}
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center gap-1">
                        {ov.label ? (
                          <small>{ov.label}</small>
                        ) : (
                          <small className="text-muted-foreground italic">—</small>
                        )}
                        {ov.label && ov.inherited && (
                          <Badge
                            variant="light"
                            className="border"
                            style={{ fontSize: '0.55rem', fontWeight: 400 }}
                            title="Inherited from an earlier snapshot (carried forward), not set here"
                          >
                            carried
                          </Badge>
                        )}
                        {snap && (
                          <Button
                            variant="link"
                            size="sm"
                            className="p-0 ml-1 text-muted-foreground"
                            style={{ fontSize: '0.75rem', lineHeight: 1 }}
                            title="Edit this subnet's label for this snapshot"
                            onClick={() => setEditSnap(snap)}
                          >
                            <PencilIcon aria-hidden="true" />
                          </Button>
                        )}
                      </div>
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        </div>
      )}

      {editSnap && (
        <SubnetSnapshotEditModal
          subnetId={subnetId}
          networkId={networkId}
          cidr={cidr}
          snapshot={editSnap}
          onClose={() => setEditSnap(null)}
          onSaved={label =>
            setOverrides(prev => ({ ...prev, [editSnap.id]: { label, inherited: false } }))
          }
        />
      )}
    </div>
  );
}
