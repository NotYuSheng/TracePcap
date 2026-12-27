import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Spinner } from '@components/common/Spinner/Spinner';
import { insightsService } from '@/features/insights/services/insightsService';
import { staleEditMessage } from '@/features/monitor/utils/staleEdit';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import { Textarea } from '@/components/ui/textarea';
import { SaveIcon } from 'lucide-react';
import { SnapshotStartTime } from './SnapshotStartTime';

interface Props {
  networkId: string;
  snapshot: NetworkSnapshot;
  onSnapshotUpdated: (updated: NetworkSnapshot) => void;
  /** After the capture's time is corrected: the order and changes may have moved, so reload them. */
  onTimelineChanged?: () => void;
}

/** What was happening during this capture, and analyst notes on it: both go to the AI for insights. */
export function SnapshotContextTab({
  networkId,
  snapshot,
  onSnapshotUpdated,
  onTimelineChanged,
}: Props) {
  const [contextDraft, setContextDraft] = useState(snapshot.context ?? '');
  const [notesDraft, setNotesDraft] = useState(snapshot.notes ?? '');
  const [savingContext, setSavingContext] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const contextChanged =
    contextDraft !== (snapshot.context ?? '') || notesDraft !== (snapshot.notes ?? '');

  const handleSaveContext = async () => {
    setSavingContext(true);
    setSaveError(null);
    try {
      const updated = await insightsService.patchSnapshot(networkId, snapshot.id, {
        context: contextDraft,
        notes: notesDraft,
        editVersion: snapshot.editVersion,
      });
      onSnapshotUpdated(updated);
    } catch (err) {
      // The draft stays: say why it didn't save (#444).
      setSaveError(staleEditMessage(err) ?? "Couldn't save. Try again.");
    } finally {
      setSavingContext(false);
    }
  };

  return (
    <div>
      {onTimelineChanged && (
        <SnapshotStartTime
          networkId={networkId}
          snapshot={snapshot}
          onTimelineChanged={onTimelineChanged}
        />
      )}
      <p className="text-muted-foreground text-sm mb-4">
        Provide context about this capture — what was happening at the time, what you were testing,
        or any operational notes. This is sent to the AI when generating insights for this snapshot.
      </p>
      <label className="mb-1 block font-semibold text-sm">Context</label>
      <Textarea
        className="h-8 text-sm mb-4"
        rows={4}
        placeholder="e.g. Post-maintenance scan after PLC firmware update on 192.168.1.45. Expected MAC changes on floor 3."
        value={contextDraft}
        onChange={e => setContextDraft(e.target.value)}
      />
      <label className="mb-1 block font-semibold text-sm">Notes</label>
      <Textarea
        className="h-8 text-sm mb-4"
        rows={3}
        placeholder="Any additional analyst notes…"
        value={notesDraft}
        onChange={e => setNotesDraft(e.target.value)}
      />
      <Button size="sm" onClick={handleSaveContext} disabled={savingContext || !contextChanged}>
        {savingContext ? (
          <>
            <Spinner animation="border" size="sm" className="mr-1" />
            Saving…
          </>
        ) : (
          <>
            <SaveIcon className="mr-1" aria-hidden="true" />
            Save
          </>
        )}
      </Button>
      {saveError && (
        <div className="text-sm text-destructive mt-2" role="alert">
          {saveError}
        </div>
      )}
    </div>
  );
}
