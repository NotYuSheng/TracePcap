import { SideDrawer } from '@components/common/SideDrawer';
import { useMemo, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Alert } from '@components/common/Alert';
import { Spinner } from '@components/common/Spinner/Spinner';
import { SubnetSnapshotHistory } from '@components/monitor/SubnetsPanel/SubnetSnapshotHistory';
import { subnetService } from '@/features/subnets/services/subnetService';
import type { SubnetDefinition, SubnetOverlapWarning } from '@/features/subnets/types/subnet.types';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import { CheckIcon, NetworkIcon, TriangleAlertIcon, WorkflowIcon } from 'lucide-react';

interface SubnetDetailModalProps {
  subnet: SubnetDefinition;
  networkId: string;
  snapshots: NetworkSnapshot[];
  /** Present when this CIDR looks like two overlapping networks (gateway IP with >1 MAC). */
  overlap?: SubnetOverlapWarning | null;
  onClose: () => void;
}

/**
 * Subnet detail modal, structured exactly like the IP/DEVICE {@code EntityDetailModal}: a
 * <em>read-only</em> present-day summary of the label at the top, then a Snapshot History table
 * where the label is set <em>per snapshot</em>. There is no separate global-label editor — the
 * present-day label is simply the latest snapshot's label, mirroring how node roles work.
 */
export function SubnetDetailModal({
  subnet,
  networkId,
  snapshots,
  overlap,
  onClose,
}: SubnetDetailModalProps) {
  const canScan = snapshots.length > 0 && subnet.id !== null;

  // Local copy of the stale state so Dismiss can clear the banner without a full reload.
  const [staleSince, setStaleSince] = useState(subnet.staleSince ?? null);
  const [dismissing, setDismissing] = useState(false);
  const staleFields = subnet.staleFields ?? [];

  const dismiss = async () => {
    if (subnet.id === null) return;
    setDismissing(true);
    try {
      await subnetService.dismissStaleness(subnet.id, networkId);
      setStaleSince(null);
    } catch {
      /* leave the banner up on failure */
    } finally {
      setDismissing(false);
    }
  };

  // Present-day = the latest snapshot's per-snapshot override label for this CIDR, falling back to
  // the subnet's global label when no per-snapshot override has been set (read-only).
  const presentDayLabel = useMemo(() => {
    const latest = [...snapshots].sort((a, b) => b.snapshotOrder - a.snapshotOrder)[0];
    return (
      latest?.subnetOverrides?.find(o => o.cidr === subnet.cidr)?.label ?? subnet.label ?? null
    );
  }, [snapshots, subnet.cidr, subnet.label]);

  return (
    <SideDrawer
      show
      onHide={onClose}
      title={
        <>
          <NetworkIcon className="mr-2" aria-hidden="true" />
          <span className="font-mono">{subnet.cidr}</span>
          {subnet.source === 'AUTO' ? (
            <Badge variant="info" className="ml-2" style={{ fontSize: '0.6rem' }}>
              Detected
            </Badge>
          ) : (
            <Badge variant="secondary" className="ml-2" style={{ fontSize: '0.6rem' }}>
              Manual
            </Badge>
          )}
        </>
      }
      titleId="subnet-detail-title"
      wide
    >
      {/* ── Overlap warning (possible two networks sharing this CIDR) ──── */}
      {overlap && (
        <Alert variant="danger" className="p-2 mb-4 text-sm">
          <div className="flex items-start gap-2">
            <WorkflowIcon className="mt-1 shrink-0" aria-hidden="true" />
            <div>
              <strong>Possible overlapping networks.</strong> In snapshot{' '}
              <strong>{overlap.snapshotOrder + 1}</strong> ({overlap.snapshotFileName}),{' '}
              <code className="font-mono">{overlap.conflictingIp}</code> is claimed by{' '}
              <strong>{overlap.macs.length}</strong> different MACs — which usually means two
              separate L2 networks are reusing this range. Labels and composition for this subnet
              may be blending both.
              <ul className="mb-0 mt-1 pl-4 font-mono">
                {overlap.macs.map(m => (
                  <li key={m}>{m}</li>
                ))}
              </ul>
            </div>
          </div>
        </Alert>
      )}

      {/* ── Present-day label (read-only) ─────────────────────────────── */}
      <div className="mb-2">
        <h6 className="border-b pb-1 mb-2">
          Label{' '}
          <span className="text-muted-foreground font-normal" style={{ fontSize: '0.75rem' }}>
            · present-day (latest snapshot)
          </span>
        </h6>
        {staleSince && (
          <Alert variant="warning" className="p-2 mb-2 text-sm">
            <div className="flex items-start gap-2">
              <TriangleAlertIcon className="mt-1 shrink-0" aria-hidden="true" />
              <div>
                <strong>This label may be stale.</strong> The subnet's composition has drifted since
                it was labelled.
                {staleFields.length > 0 && (
                  <ul className="mb-0 mt-1 pl-4">
                    {staleFields.slice(0, 6).map((f, i) => (
                      <li key={i}>{f}</li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
            <div className="mt-2">
              <Button
                variant="outline"
                size="sm"
                className="py-0"
                style={{ fontSize: '0.75rem' }}
                onClick={dismiss}
                disabled={dismissing}
                title="Mark the label as still correct and reset the composition baseline"
              >
                {dismissing ? (
                  <>
                    <Spinner size="sm" className="mr-1" />
                    Dismissing…
                  </>
                ) : (
                  <>
                    <CheckIcon className="mr-1" aria-hidden="true" />
                    Dismiss — label is still correct
                  </>
                )}
              </Button>
            </div>
          </Alert>
        )}
        {presentDayLabel ? (
          <div className="p-2 rounded text-sm bg-muted">
            <div className="font-semibold">
              {presentDayLabel}
              {staleSince && (
                <Badge variant="warning" className="ml-2" style={{ fontSize: '0.6rem' }}>
                  <TriangleAlertIcon className="mr-1" aria-hidden="true" />
                  Stale
                </Badge>
              )}
            </div>
          </div>
        ) : (
          <p className="text-muted-foreground text-sm italic mb-0">
            No label assigned. Set one per snapshot in the history below.
          </p>
        )}
      </div>

      {/* ── Per-snapshot history (where labels are set) ───────────────── */}
      {canScan && subnet.id !== null && (
        <SubnetSnapshotHistory
          subnetId={subnet.id}
          cidr={subnet.cidr}
          networkId={networkId}
          snapshots={snapshots}
        />
      )}
    </SideDrawer>
  );
}
