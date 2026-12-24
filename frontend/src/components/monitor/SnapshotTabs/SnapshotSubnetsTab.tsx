import { useCallback, useEffect, useState } from 'react';
import { Button, buttonVariants } from '@/components/ui/button';
import { Spinner } from '@components/common/Spinner/Spinner';
import { insightsService } from '@/features/insights/services/insightsService';
import { subnetService } from '@/features/subnets/services/subnetService';
import type { SubnetDefinition } from '@/features/subnets/types/subnet.types';
import { staleEditMessage } from '@/features/monitor/utils/staleEdit';
import type { NetworkSnapshot, SubnetOverrideInput } from '@/features/monitor/types/monitor.types';
import { badgeVariants } from '@/components/ui/badge';
import { cn } from '@/lib/utils';
import { Input } from '@/components/ui/input';
import {
  NetworkIcon,
  PencilIcon,
  PlusIcon,
  RotateCcwIcon,
  SaveIcon,
  Trash2Icon,
} from 'lucide-react';

interface Props {
  networkId: string;
  snapshot: NetworkSnapshot;
  onSnapshotUpdated: (updated: NetworkSnapshot) => void;
}

/** This capture's own subnet list, overriding the network's for its change detection. */
export function SnapshotSubnetsTab({ networkId, snapshot, onSnapshotUpdated }: Props) {
  const [subnetDraft, setSubnetDraft] = useState<SubnetOverrideInput[]>(
    (snapshot.subnetOverrides ?? []).map(o => ({
      cidr: o.cidr,
      label: o.label,
      description: o.description,
      inherited: o.inherited,
    }))
  );
  const [subnetCustomizeMode, setSubnetCustomizeMode] = useState(
    (snapshot.subnetOverrides ?? []).length > 0
  );
  const [subnetNewCidr, setSubnetNewCidr] = useState('');
  const [subnetNewLabel, setSubnetNewLabel] = useState('');
  const [loadingGlobals, setLoadingGlobals] = useState(false);
  const [savingSubnets, setSavingSubnets] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const subnetOverridesActive = subnetCustomizeMode;

  // Detect unsaved subnet edits by comparing the draft against the persisted overrides.
  const serializeOverrides = (
    rows: { cidr: string; label: string | null; description: string | null }[]
  ) => rows.map(o => `${o.cidr}|${o.label ?? ''}|${o.description ?? ''}`).join(',');
  const subnetChanged =
    serializeOverrides(subnetDraft) !== serializeOverrides(snapshot.subnetOverrides ?? []);

  // Stable key: changes only when the server-persisted overrides actually change (IDs rotate on each save)
  const savedOverrideKey = (snapshot.subnetOverrides ?? []).map(o => o.id).join(',');
  // Keep draft in sync when parent updates the snapshot (e.g. after save), without resetting on every poll
  useEffect(() => {
    const saved = snapshot.subnetOverrides ?? [];
    setSubnetDraft(
      saved.map(o => ({
        cidr: o.cidr,
        label: o.label,
        description: o.description,
        inherited: o.inherited,
      }))
    );
    setSubnetCustomizeMode(saved.length > 0);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [snapshot.id, savedOverrideKey]);

  const handleLoadGlobalSubnets = useCallback(async () => {
    setLoadingGlobals(true);
    try {
      const globals = await subnetService.list(networkId);
      setSubnetDraft(
        globals.map((s: SubnetDefinition) => ({
          cidr: s.cidr,
          label: s.label ?? null,
          description: s.description ?? null,
          inherited: true,
        }))
      );
    } catch {
      // fetch failed — user can still add CIDRs manually
    } finally {
      setSubnetCustomizeMode(true);
      setLoadingGlobals(false);
    }
  }, [networkId]);

  const updateSubnetRow = (i: number, field: 'cidr' | 'label', value: string | null) => {
    setSubnetDraft(prev =>
      prev.map((o, idx) => (idx === i ? { ...o, [field]: value, inherited: false } : o))
    );
  };

  const removeSubnetRow = (i: number) => setSubnetDraft(prev => prev.filter((_, idx) => idx !== i));

  const addSubnetRow = () => {
    const cidr = subnetNewCidr.trim();
    if (!cidr) return;
    setSubnetDraft(prev => [
      ...prev,
      { cidr, label: subnetNewLabel.trim() || null, description: null, inherited: false },
    ]);
    setSubnetNewCidr('');
    setSubnetNewLabel('');
  };

  const handleSaveSubnets = async () => {
    setSavingSubnets(true);
    setSaveError(null);
    try {
      const updated = await insightsService.patchSnapshot(networkId, snapshot.id, {
        subnetOverrides: subnetDraft,
        editVersion: snapshot.editVersion,
      });
      onSnapshotUpdated(updated);
    } catch (err) {
      setSaveError(staleEditMessage(err) ?? "Couldn't save the subnets. Try again.");
    } finally {
      setSavingSubnets(false);
    }
  };

  const handleResetSubnets = async () => {
    setSavingSubnets(true);
    try {
      const updated = await insightsService.patchSnapshot(networkId, snapshot.id, {
        subnetOverrides: [],
        editVersion: snapshot.editVersion,
      });
      onSnapshotUpdated(updated);
      setSubnetDraft([]);
      setSubnetCustomizeMode(false);
    } catch (err) {
      setSaveError(staleEditMessage(err) ?? "Couldn't reset the subnets. Try again.");
    } finally {
      setSavingSubnets(false);
    }
  };

  return (
    <div>
      <p className="text-muted-foreground text-sm mb-4">
        Override which CIDR ranges are treated as <strong>internal</strong> for this snapshot's
        change detection. If no overrides are set, the global subnet definitions apply.
      </p>

      {!subnetOverridesActive ? (
        <div className="text-center py-6 border rounded bg-muted">
          <NetworkIcon
            style={{ fontSize: '2rem' }}
            className="text-muted-foreground block mb-2"
            aria-hidden="true"
          />
          <p className="text-muted-foreground text-sm mb-4">
            Using global subnet definitions for change detection.
          </p>
          <Button
            variant="outline"
            size="sm"
            disabled={loadingGlobals}
            onClick={handleLoadGlobalSubnets}
          >
            {loadingGlobals ? (
              <>
                <Spinner animation="border" size="sm" className="mr-1" />
                Loading…
              </>
            ) : (
              <>
                <PencilIcon className="mr-1" aria-hidden="true" />
                Customize for this snapshot
              </>
            )}
          </Button>
        </div>
      ) : (
        <>
          <div className="flex items-center justify-between mb-2">
            <span className="text-sm text-muted-foreground">
              {subnetDraft.length} range{subnetDraft.length !== 1 ? 's' : ''}&nbsp;—&nbsp;
              <span className="text-success">
                {subnetDraft.filter(o => o.inherited).length} inherited
              </span>
              ,&nbsp;
              <span className="text-primary">
                {subnetDraft.filter(o => !o.inherited).length} custom
              </span>
            </span>
            <Button
              variant="outline"
              size="sm"
              disabled={savingSubnets}
              onClick={handleResetSubnets}
              title="Remove all overrides and fall back to global definitions"
              className="text-destructive"
            >
              <RotateCcwIcon className="mr-1" aria-hidden="true" />
              Reset to global
            </Button>
          </div>

          {subnetDraft.length > 0 ? (
            <div className="overflow-x-auto mb-4">
              <table
                className="data-table data-table-sm data-table-bordered mb-0"
                style={{ fontSize: '0.82rem' }}
              >
                <thead className="bg-muted/50">
                  <tr>
                    <th style={{ width: '38%' }}>CIDR</th>
                    <th>Label</th>
                    <th style={{ width: '6rem' }}></th>
                  </tr>
                </thead>
                <tbody>
                  {subnetDraft.map((o, i) => (
                    <tr key={i}>
                      <td>
                        <Input
                          className="h-8 text-sm font-mono"
                          value={o.cidr}
                          onChange={e => updateSubnetRow(i, 'cidr', e.target.value)}
                          style={{ fontSize: '0.8rem' }}
                        />
                      </td>
                      <td>
                        <Input
                          className="h-8 text-sm"
                          value={o.label ?? ''}
                          onChange={e => updateSubnetRow(i, 'label', e.target.value || null)}
                          placeholder="Optional"
                          style={{ fontSize: '0.8rem' }}
                        />
                      </td>
                      <td className="text-center align-middle">
                        {o.inherited && (
                          <span
                            className={cn(
                              badgeVariants({ variant: 'default' }),
                              'bg-secondary mr-1 text-secondary-foreground'
                            )}
                            style={{ fontSize: '0.6rem' }}
                          >
                            Inherited
                          </span>
                        )}
                        <button
                          type="button"
                          className={cn(
                            buttonVariants({ variant: 'outline', size: 'sm' }),
                            'text-destructive p-0'
                          )}
                          style={{ width: 22, height: 22, lineHeight: 1 }}
                          onClick={() => removeSubnetRow(i)}
                          title="Remove"
                        >
                          <Trash2Icon style={{ fontSize: '0.7rem' }} aria-hidden="true" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ) : (
            <p className="text-muted-foreground text-center text-sm py-2 mb-4 border rounded">
              No ranges configured. Saving an empty list reverts this snapshot to global
              definitions.
            </p>
          )}

          <div className="flex gap-2 items-center mb-4 flex-wrap">
            <Input
              className="h-8 text-sm font-mono"
              placeholder="e.g. 192.168.1.0/24"
              value={subnetNewCidr}
              onChange={e => setSubnetNewCidr(e.target.value)}
              onKeyDown={e => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  addSubnetRow();
                }
              }}
              style={{ maxWidth: 200, fontSize: '0.82rem' }}
            />
            <Input
              className="h-8 text-sm"
              placeholder="Label (optional)"
              value={subnetNewLabel}
              onChange={e => setSubnetNewLabel(e.target.value)}
              onKeyDown={e => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  addSubnetRow();
                }
              }}
              style={{ maxWidth: 200, fontSize: '0.82rem' }}
            />
            <Button
              variant="outline"
              size="sm"
              onClick={addSubnetRow}
              disabled={!subnetNewCidr.trim()}
            >
              <PlusIcon className="mr-1" aria-hidden="true" />
              Add CIDR
            </Button>
          </div>

          <Button size="sm" onClick={handleSaveSubnets} disabled={savingSubnets || !subnetChanged}>
            {savingSubnets ? (
              <>
                <Spinner animation="border" size="sm" className="mr-1" />
                Saving…
              </>
            ) : (
              <>
                <SaveIcon className="mr-1" aria-hidden="true" />
                Save subnet overrides
              </>
            )}
          </Button>
          {saveError && (
            <div className="text-sm text-destructive mt-2" role="alert">
              {saveError}
            </div>
          )}
        </>
      )}
    </div>
  );
}
