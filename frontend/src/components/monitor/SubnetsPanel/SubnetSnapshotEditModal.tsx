import { SideDrawer } from '@components/common/SideDrawer';
import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { PermissionLock } from '@components/common/PermissionLock';
import { usePermission } from '@/features/me/useMe';
import { Alert } from '@components/common/Alert';
import { Spinner } from '@components/common/Spinner/Spinner';
import { insightsService } from '@/features/insights/services/insightsService';
import { aiJobsService } from '@/features/aiJobs/aiJobsService';
import { useAiJob } from '@/features/aiJobs/useAiJob';
import { AiJobStatus } from '@components/common/AiJobStatus/AiJobStatus';
import type { NetworkSnapshot, SubnetOverrideInput } from '@/features/monitor/types/monitor.types';
import { SparklesIcon, TriangleAlertIcon } from 'lucide-react';

interface SubnetSnapshotEditModalProps {
  subnetId: number;
  networkId: string;
  cidr: string;
  snapshot: NetworkSnapshot;
  onClose: () => void;
  /** Called after a successful save with the label that was set for this snapshot (or null). */
  onSaved: (label: string | null) => void;
}

/**
 * Per-snapshot subnet label editor (the subnet analog of {@link RoleEditModal}). Opened from a
 * Snapshot History row; sets this subnet's label/description *for that snapshot only* via a
 * snapshot subnet override, leaving the global definition and other snapshots untouched.
 */
export function SubnetSnapshotEditModal({
  subnetId,
  networkId,
  cidr,
  snapshot,
  onClose,
  onSaved,
}: SubnetSnapshotEditModalProps) {
  const existing = (snapshot.subnetOverrides ?? []).find(o => o.cidr === cidr);
  const [label, setLabel] = useState(existing?.label ?? '');
  const [description, setDescription] = useState(existing?.description ?? '');
  const [saving, setSaving] = useState(false);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  // The suggestion runs in the background (one job at a time for the model): closing this doesn't
  // lose it, and reopening picks it up. Scoped to THIS snapshot's traffic, like the role editor.
  const labelJob = useAiJob<{ label?: string; description?: string }>(
    'SUBNET_LABEL',
    networkId,
    {
      onDone: s => {
        if (s?.label) setLabel(s.label);
        if (s?.description) setDescription(s.description);
      },
      onFailed: job =>
        setError(
          job.error?.message ||
            'Suggestion failed. Check that the LLM server is reachable (LLM_BASE_URL).'
        ),
    },
    `subnet:${subnetId}:${snapshot.fileId}`
  );
  const suggesting = starting || labelJob.active;

  const ai = usePermission('ASK_AI');
  const suggest = async () => {
    setStarting(true);
    setError(null);
    try {
      await labelJob.start(() =>
        aiJobsService.startSubnetLabel(subnetId, networkId, snapshot.fileId)
      );
    } catch (err: unknown) {
      // e.g. 422 straight away: no member nodes seen in this capture.
      const apiMsg = (err as { response?: { data?: { message?: string } } })?.response?.data
        ?.message;
      setError(
        apiMsg ??
          (err instanceof Error
            ? err.message
            : 'Suggestion failed. Check that the LLM server is reachable (LLM_BASE_URL).')
      );
    } finally {
      setStarting(false);
    }
  };

  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      // patchSnapshot replaces the whole override set, so merge this CIDR into the existing rows.
      const others: SubnetOverrideInput[] = (snapshot.subnetOverrides ?? [])
        .filter(o => o.cidr !== cidr)
        .map(o => ({
          cidr: o.cidr,
          label: o.label,
          description: o.description,
          inherited: o.inherited,
        }));
      // Clearing both fields removes the direct override entirely, so the subnet falls back to a
      // carried-forward label (or the global definition) rather than pinning a blank direct override.
      const merged: SubnetOverrideInput[] = [...others];
      if (label.trim() || description.trim()) {
        merged.push({
          cidr,
          label: label.trim() || null,
          description: description.trim() || null,
          inherited: false,
        });
      }
      await insightsService.patchSnapshot(networkId, snapshot.id, { subnetOverrides: merged });
      onSaved(label.trim() || null);
      onClose();
    } catch {
      setError('Failed to save the per-snapshot label.');
    } finally {
      setSaving(false);
    }
  };

  return (
    <SideDrawer
      show
      onHide={onClose}
      title={
        <>
          Edit label for this snapshot
          <span className="text-muted-foreground font-normal ml-2" style={{ fontSize: '0.8rem' }}>
            · {snapshot.fileName}
          </span>
        </>
      }
      titleId="subnet-snapshot-edit-title"
      footer={
        <>
          <div className="flex justify-end gap-2 w-full">
            <Button variant="outline" size="sm" onClick={onClose} disabled={saving}>
              Cancel
            </Button>
            <Button size="sm" onClick={save} disabled={saving}>
              {saving ? (
                <>
                  <Spinner size="sm" className="mr-1" />
                  Saving…
                </>
              ) : (
                'Save'
              )}
            </Button>
          </div>
        </>
      }
    >
      <p className="text-muted-foreground text-sm mb-2">
        Sets <code className="font-mono">{cidr}</code>'s label for this snapshot only. It
        overrides the present-day label here without changing the global definition or other
        snapshots. Leave blank to fall back to the global label.
      </p>
      {error && (
        <Alert variant="warning" className="p-2 mb-2 text-sm flex items-start gap-2">
          <TriangleAlertIcon className="mt-1 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </Alert>
      )}
      <Label className="text-sm mb-1">Label</Label>
      <Input
        className="h-8 text-sm mb-2"
        placeholder="e.g. IoT sensor cluster"
        value={label}
        onChange={e => setLabel(e.target.value)}
        autoFocus
      />
      <Label className="text-sm mb-1">Description (optional)</Label>
      <Textarea
        className="mb-2"
        rows={3}
        placeholder="What this subnet was in this snapshot"
        value={description}
        onChange={e => setDescription(e.target.value)}
      />
      <Button
        variant="outline"
        size="sm"
        onClick={suggest}
        disabled={suggesting || saving || !ai.allowed}
      >
        {suggesting ? (
          <>
            <Spinner size="sm" className="mr-1" />
            Suggesting…
          </>
        ) : (
          <>
            <SparklesIcon className="mr-1" aria-hidden="true" />
            Suggest with AI
          </>
        )}
      </Button>
      <PermissionLock action="ASK_AI" className="ml-1 self-center" />
      {labelJob.active && labelJob.job && (
        <div className="mt-2">
          <AiJobStatus
            compact
            job={labelJob.job}
            doing="Suggesting a label"
            whenDone="You can close this; the suggestion fills in here when you're back."
            onCancel={() => {
              labelJob.cancel().catch(() => {});
            }}
          />
        </div>
      )}
    </SideDrawer>
  );
}
