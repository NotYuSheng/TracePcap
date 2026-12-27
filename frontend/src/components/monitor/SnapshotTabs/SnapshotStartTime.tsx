import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { SideDrawer } from '@components/common/SideDrawer';
import { Spinner } from '@components/common/Spinner/Spinner';
import { InfoHint } from '@components/common/InfoHint';
import { insightsService } from '@/features/insights/services/insightsService';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import {
  formatDateTime,
  fromZonedInputValue,
  toZonedInputValue,
  zoneLabel,
} from '@/utils/formatters/time';
import { ClockIcon } from 'lucide-react';

/**
 * When a capture starts (#359): its first packet's time, or one set by hand for a capture recorded
 * on a wrong clock. The network's captures are ordered by it, so changing it can move this capture
 * and work its changes out again: `onTimelineChanged` reloads the network after a save.
 */
export function SnapshotStartTime({
  networkId,
  snapshot,
  onTimelineChanged,
}: {
  networkId: string;
  snapshot: NetworkSnapshot;
  onTimelineChanged: () => void;
}) {
  const [editing, setEditing] = useState(false);
  const own = snapshot.startTimeOverridden ? snapshot.capturedStartTime : snapshot.startTime;

  return (
    <div className="mb-5" data-testid="snapshot-start-time">
      <div className="flex items-center gap-1 font-semibold text-sm mb-1">
        <ClockIcon className="size-4" aria-hidden="true" />
        Capture time
        <InfoHint
          id={`start-time-${snapshot.id}`}
          title="Capture time"
          kind="How it works"
          source="the capture's first packet, unless set by hand"
          docs="features/network-monitor"
          label="About the capture time"
        >
          The network's captures are put in order by when they start. If a capture was recorded on a
          wrong clock, set its real start here: it moves to its place, and its changes are worked
          out again against the captures either side.
        </InfoHint>
      </div>
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1 text-sm">
        <span>{snapshot.startTime ? formatDateTime(snapshot.startTime) : 'Unknown'}</span>
        <span className="text-muted-foreground">
          {snapshot.startTimeOverridden
            ? `set by hand; its packets say ${own ? formatDateTime(own) : 'nothing'}`
            : 'from its first packet'}
        </span>
        <Button variant="link" size="sm" className="p-0 h-auto" onClick={() => setEditing(true)}>
          Correct the time
        </Button>
      </div>
      {editing && (
        <StartTimeDrawer
          networkId={networkId}
          snapshot={snapshot}
          ownStart={own ?? null}
          onHide={() => setEditing(false)}
          onSaved={() => {
            setEditing(false);
            onTimelineChanged();
          }}
        />
      )}
    </div>
  );
}

function StartTimeDrawer({
  networkId,
  snapshot,
  ownStart,
  onHide,
  onSaved,
}: {
  networkId: string;
  snapshot: NetworkSnapshot;
  ownStart: string | null;
  onHide: () => void;
  onSaved: () => void;
}) {
  const [value, setValue] = useState(
    snapshot.startTime ? toZonedInputValue(snapshot.startTime, { seconds: true }) : ''
  );
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const save = async (startTime: string | null) => {
    setSaving(true);
    setError(null);
    try {
      await insightsService.setSnapshotStartTime(networkId, snapshot.id, startTime);
      onSaved();
    } catch {
      setError("Couldn't save the time. Try again.");
      setSaving(false);
    }
  };

  return (
    <SideDrawer
      show
      onHide={() => !saving && onHide()}
      title="Correct the capture time"
      titleId="snapshot-start-time-title"
      footer={
        <>
          <Button variant="secondary" onClick={onHide} disabled={saving}>
            Cancel
          </Button>
          <Button type="submit" form="snapshot-start-time-form" disabled={saving || !value}>
            {saving && <Spinner animation="border" size="sm" className="mr-1" />}
            Save
          </Button>
        </>
      }
    >
      <form
        id="snapshot-start-time-form"
        onSubmit={e => {
          e.preventDefault();
          if (value) void save(fromZonedInputValue(value));
        }}
      >
        <p className="text-sm mb-4">
          <span className="font-semibold">{snapshot.fileName}</span>
          <br />
          <span className="text-muted-foreground">
            Its packets start {ownStart ? formatDateTime(ownStart) : 'at an unknown time'}.
          </span>
        </p>
        <Label htmlFor="snapshot-start-time-input" className="font-semibold">
          When it really started ({zoneLabel()})
        </Label>
        <Input
          id="snapshot-start-time-input"
          type="datetime-local"
          step={1}
          value={value}
          onChange={e => setValue(e.target.value)}
          className="mt-1"
        />
        <p className="text-sm text-muted-foreground mt-2">
          The network's captures are re-ordered by start time. If this one moves, the changes along
          the timeline are worked out again. A change that comes back the same keeps its review and
          notes.
        </p>
        {snapshot.startTimeOverridden && (
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="mt-2"
            disabled={saving}
            onClick={() => void save(null)}
          >
            Use its own time again
          </Button>
        )}
        {error && (
          <div className="text-sm text-destructive mt-3" role="alert">
            {error}
          </div>
        )}
      </form>
    </SideDrawer>
  );
}
