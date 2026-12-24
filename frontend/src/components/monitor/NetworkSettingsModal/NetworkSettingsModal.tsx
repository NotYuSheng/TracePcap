import { SideDrawer } from '@components/common/SideDrawer';
import { useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { NativeSelect } from '@/components/ui/native-select';
import { Alert } from '@components/common/Alert';
import { Spinner } from '@components/common/Spinner/Spinner';
import type { NetworkSettings } from '@/features/monitor/types/monitor.types';
import { DEFAULT_NETWORK_SETTINGS, describeRule } from '@/features/monitor/utils/presence';
import { staleEditMessage } from '@/features/monitor/utils/staleEdit';
import { usePermission } from '@/features/me/useMe';
import { LockIcon } from 'lucide-react';

interface NetworkSettingsModalProps {
  show: boolean;
  onHide: () => void;
  /** The network's current settings; missing means the defaults. */
  initial?: NetworkSettings;
  onSave: (settings: NetworkSettings) => Promise<void>;
}

const MAX_THRESHOLD = 3650;

/**
 * Per-network settings (#468, #488). Today that's the inactivity rule: how long a device, IP or
 * protocol can go unseen before the drift panels call it "no longer seen" instead of "quiet".
 */
/** Settings show megabytes; the API keeps bytes. */
const BYTES_PER_MB = 1_048_576;

export const NetworkSettingsModal = ({
  show,
  onHide,
  initial,
  onSave,
}: NetworkSettingsModalProps) => {
  const current = initial ?? DEFAULT_NETWORK_SETTINGS;
  const [mode, setMode] = useState<NetworkSettings['inactivityMode']>(current.inactivityMode);
  const [threshold, setThreshold] = useState(String(current.inactivityThreshold));
  const [ratio, setRatio] = useState(
    String(current.volumeSpikeRatio ?? DEFAULT_NETWORK_SETTINGS.volumeSpikeRatio)
  );
  const [minMb, setMinMb] = useState(
    String(
      (current.volumeSpikeMinBytes ?? DEFAULT_NETWORK_SETTINGS.volumeSpikeMinBytes!) / BYTES_PER_MB
    )
  );
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // Who may change this is configurable (#915). Everything stays visible, greyed out with the reason.
  const { allowed, reason } = usePermission('NETWORK_SETTINGS');
  const locked = saving || !allowed;

  useEffect(() => {
    if (show) {
      setMode(current.inactivityMode);
      setThreshold(String(current.inactivityThreshold));
      setRatio(String(current.volumeSpikeRatio ?? DEFAULT_NETWORK_SETTINGS.volumeSpikeRatio));
      setMinMb(
        String(
          (current.volumeSpikeMinBytes ?? DEFAULT_NETWORK_SETTINGS.volumeSpikeMinBytes!) /
            BYTES_PER_MB
        )
      );
      setError(null);
    }
  }, [
    show,
    current.inactivityMode,
    current.inactivityThreshold,
    current.volumeSpikeRatio,
    current.volumeSpikeMinBytes,
  ]);

  const n = Number(threshold);
  const thresholdValid = Number.isInteger(n) && n >= 1 && n <= MAX_THRESHOLD;
  const ratioN = Number(ratio);
  const ratioValid = Number.isFinite(ratioN) && ratioN >= 1.5 && ratioN <= 1000;
  const minMbN = Number(minMb);
  const minValid = Number.isFinite(minMbN) && minMbN >= 0;
  const valid = thresholdValid && ratioValid && minValid;
  const draft: NetworkSettings = {
    inactivityMode: mode,
    inactivityThreshold: thresholdValid ? n : 1,
    volumeSpikeRatio: ratioValid ? ratioN : DEFAULT_NETWORK_SETTINGS.volumeSpikeRatio,
    volumeSpikeMinBytes: minValid
      ? Math.round(minMbN * BYTES_PER_MB)
      : DEFAULT_NETWORK_SETTINGS.volumeSpikeMinBytes,
    editVersion: current.editVersion,
  };
  const isDefault =
    mode === DEFAULT_NETWORK_SETTINGS.inactivityMode &&
    n === DEFAULT_NETWORK_SETTINGS.inactivityThreshold &&
    ratioN === DEFAULT_NETWORK_SETTINGS.volumeSpikeRatio &&
    Math.round(minMbN * BYTES_PER_MB) === DEFAULT_NETWORK_SETTINGS.volumeSpikeMinBytes;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!valid) return;
    setSaving(true);
    setError(null);
    try {
      await onSave(draft);
      onHide();
    } catch (err) {
      const apiMsg = (err as { response?: { status?: number; data?: { message?: string } } })
        ?.response;
      setError(
        staleEditMessage(err) ??
          (apiMsg?.status === 403 && apiMsg.data?.message
            ? apiMsg.data.message
            : 'Failed to save settings. Please try again.')
      );
    } finally {
      setSaving(false);
    }
  };

  return (
    <SideDrawer
      show={show}
      onHide={() => !saving && onHide()}
      title="Network settings"
      titleId="network-settings-title"
      footer={
        <>
          <Button
            variant="link"
            type="button"
            className="mr-auto"
            onClick={() => {
              setMode(DEFAULT_NETWORK_SETTINGS.inactivityMode);
              setThreshold(String(DEFAULT_NETWORK_SETTINGS.inactivityThreshold));
              setRatio(String(DEFAULT_NETWORK_SETTINGS.volumeSpikeRatio));
              setMinMb(String(DEFAULT_NETWORK_SETTINGS.volumeSpikeMinBytes! / BYTES_PER_MB));
            }}
            disabled={locked || isDefault}
          >
            Reset to default
          </Button>
          <Button variant="secondary" type="button" onClick={onHide} disabled={saving}>
            Cancel
          </Button>
          <Button type="submit" form="network-settings-form" disabled={locked || !valid}>
            {saving ? (
              <>
                <Spinner animation="border" size="sm" className="mr-2" />
                Saving…
              </>
            ) : (
              'Save'
            )}
          </Button>
        </>
      }
    >
      <form onSubmit={handleSubmit} id="network-settings-form">
        {error && (
          <Alert variant="danger" className="py-2">
            {error}
          </Alert>
        )}
        {!allowed && (
          <Alert variant="info" className="py-2" data-testid="settings-locked">
            <LockIcon aria-hidden="true" className="mr-2" />
            You can view these settings but not change them:{' '}
            {reason ?? 'only admins can change this.'}
          </Alert>
        )}
        <h6 className="mb-1">When does something count as "no longer seen"?</h6>
        <p className="text-sm text-muted-foreground">
          A device, IP or protocol missing from the latest capture may simply have been quiet during
          it. Until it passes this rule, the drift panels show it as <strong>quiet</strong> (dashed)
          rather than <strong>no longer seen</strong> (struck through).
        </p>

        <div className="mb-4">
          <Label htmlFor="inactivity-mode">Count by</Label>
          <NativeSelect
            id="inactivity-mode"
            value={mode}
            onChange={e => setMode(e.target.value as NetworkSettings['inactivityMode'])}
            disabled={locked}
          >
            <option value="SNAPSHOTS">Captures: missing from the last N captures</option>
            <option value="DAYS">Days: not seen for N days before the latest capture</option>
          </NativeSelect>
          <p className="mt-1 block text-xs text-muted-foreground">
            {mode === 'SNAPSHOTS'
              ? 'Suits irregular capture schedules.'
              : 'Suits regular schedules. Counted from the latest capture, not today, so reviewing old captures works.'}
          </p>
        </div>

        <div className="mb-4">
          <Label htmlFor="inactivity-threshold">
            {mode === 'SNAPSHOTS' ? 'Number of captures' : 'Number of days'}
          </Label>
          <Input
            id="inactivity-threshold"
            type="number"
            min={1}
            max={MAX_THRESHOLD}
            step={1}
            value={threshold}
            onChange={e => setThreshold(e.target.value)}
            aria-invalid={!thresholdValid}
            disabled={locked}
          />
          <p className="field-feedback mt-1 text-sm text-destructive">
            Enter a whole number from 1 to {MAX_THRESHOLD}.
          </p>
        </div>

        {thresholdValid && (
          <p className="text-sm mb-0" data-testid="rule-preview">
            Something is <strong>{describeRule(draft)}</strong>.
            {isDefault && ' This is the default, and how the panels have always behaved.'}
          </p>
        )}

        <h6 className="mt-6 mb-1">When is a host's traffic a spike?</h6>
        <p className="text-sm text-muted-foreground">
          A host inside the network is compared with its usual: the median of what it moved in its
          earlier captures (it needs two). A large upload is a warning, worth checking for
          exfiltration; a large download, a note.
        </p>
        <div className="flex gap-4 flex-wrap">
          <div className="mb-4">
            <Label htmlFor="volume-spike-ratio">Times its usual</Label>
            <Input
              id="volume-spike-ratio"
              type="number"
              min={1.5}
              max={1000}
              step={0.5}
              value={ratio}
              onChange={e => setRatio(e.target.value)}
              aria-invalid={!ratioValid}
              disabled={locked}
              style={{ width: 140 }}
            />
            <p className="field-feedback mt-1 text-sm text-destructive">From 1.5 to 1000.</p>
          </div>
          <div className="mb-4">
            <Label htmlFor="volume-spike-min">And at least (MB)</Label>
            <Input
              id="volume-spike-min"
              type="number"
              min={0}
              step={0.5}
              value={minMb}
              onChange={e => setMinMb(e.target.value)}
              aria-invalid={!minValid}
              disabled={locked}
              style={{ width: 140 }}
            />
            <p className="field-feedback mt-1 text-sm text-destructive">Zero or more.</p>
          </div>
        </div>
        {ratioValid && minValid && (
          <p className="text-sm mb-0" data-testid="spike-preview">
            A host that moves <strong>{ratioN}× its usual</strong>, and at least{' '}
            <strong>{minMbN} MB</strong>, is a spike. Changing this re-checks every capture.
          </p>
        )}
      </form>
    </SideDrawer>
  );
};
