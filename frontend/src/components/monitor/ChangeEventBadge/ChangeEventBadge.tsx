import { formatDateTime } from '@/utils/formatters/time';
import { Spinner } from '@components/common/Spinner/Spinner';
import { useState, useEffect } from 'react';
import { Button } from '@/components/ui/button';
import { Textarea } from '@/components/ui/textarea';
import { IconTooltip } from '@components/common/IconTooltip';
import type { ChangeEvent, NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import { parseDateTime } from '@/utils/dateUtils';
import { severityHex, severityIcon } from '@/utils/severityColors';
import { staleEditMessage } from '@/features/monitor/utils/staleEdit';
import { describeEvent } from '@/features/monitor/utils/describeChange';
import { MessageSquareTextIcon } from 'lucide-react';
import { Icon } from '@components/common/Icon';

interface ChangeEventBadgeProps {
  event: ChangeEvent;
  snapshots: NetworkSnapshot[];
  onPatch: (eventId: string, patch: { reviewed?: boolean; notes?: string | null }) => Promise<void>;
  /** For a narrow column: no capture line or timestamp, and the text wraps. */
  compact?: boolean;
}

export const ChangeEventBadge = ({
  event,
  snapshots,
  onPatch,
  compact = false,
}: ChangeEventBadgeProps) => {
  const toSnap = snapshots.find(s => s.id === event.toSnapshotId);
  const detectedMs = parseDateTime(event.detectedAt as unknown as string | number[]);
  const formattedTime = formatDateTime(detectedMs);

  const [showNotes, setShowNotes] = useState(false);
  const [draftNotes, setDraftNotes] = useState(event.notes ?? '');
  const [notesError, setNotesError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  // Optimistic local state so UI responds immediately
  const [localReviewed, setLocalReviewed] = useState(event.reviewed);
  const [localNotes, setLocalNotes] = useState(event.notes ?? '');

  // Keep local state in sync when the parent refreshes the event from the server
  useEffect(() => {
    setLocalReviewed(event.reviewed);
  }, [event.reviewed]);
  useEffect(() => {
    setLocalNotes(event.notes ?? '');
  }, [event.notes]);

  const handleReviewToggle = async () => {
    const next = !localReviewed;
    setLocalReviewed(next);
    setSaving(true);
    try {
      await onPatch(event.id, { reviewed: next });
    } catch {
      setLocalReviewed(!next); // revert on error
    } finally {
      setSaving(false);
    }
  };

  const handleSaveNotes = async () => {
    setSaving(true);
    setNotesError(null);
    try {
      await onPatch(event.id, { notes: draftNotes.trim() || null });
      setLocalNotes(draftNotes.trim());
      setShowNotes(false);
    } catch (err) {
      // Keep what they typed: say why it didn't save rather than throw their words away.
      setNotesError(staleEditMessage(err) ?? "Couldn't save the notes. Try again.");
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="py-2 border-b">
      <div
        className={`flex flex-wrap items-start gap-x-4 gap-y-1${localReviewed ? ' opacity-50' : ''}`}
        style={{ transition: 'opacity 0.2s' }}
      >
        <Icon
          name={severityIcon(event.severity)}
          style={{ color: severityHex(event.severity) }}
          className="shrink-0 mt-1"
          aria-hidden="true"
        />
        {/* The text wants 12rem: narrower than that, the time and buttons drop below it (#348). */}
        <div className="grow basis-48 min-w-0">
          <div className="break-words" style={{ overflowWrap: 'anywhere' }}>
            {describeEvent(event)}
          </div>
          {toSnap && !compact && (
            <small className="text-muted-foreground block">
              Snapshot {toSnap.snapshotOrder + 1}: {toSnap.fileName}
            </small>
          )}
          {localNotes && !showNotes && (
            <small className="text-muted-foreground italic block mt-1">
              <MessageSquareTextIcon className="mr-1" aria-hidden="true" />
              {localNotes}
            </small>
          )}
        </div>

        <div className="flex items-center gap-2 shrink-0 ml-auto">
          {!compact && (
            <small className="text-muted-foreground whitespace-nowrap">{formattedTime}</small>
          )}
          <IconTooltip text={showNotes ? 'Hide notes' : localNotes ? 'Edit notes' : 'Add notes'}>
            <Button
              variant="link"
              size="sm"
              className="p-0 text-muted-foreground"
              aria-label={showNotes ? 'Hide notes' : localNotes ? 'Edit notes' : 'Add notes'}
              onClick={() => {
                setShowNotes(v => !v);
                setDraftNotes(localNotes);
              }}
            >
              <Icon
                name={localNotes ? 'chat-left-text-fill' : 'chat-left-text'}
                aria-hidden="true"
              />
            </Button>
          </IconTooltip>
          <IconTooltip text={localReviewed ? 'Mark as unreviewed' : 'Mark as reviewed'}>
            <Button
              variant="link"
              size="sm"
              className={`p-0 ${localReviewed ? 'text-success' : 'text-muted'}`}
              aria-label={localReviewed ? 'Mark as unreviewed' : 'Mark as reviewed'}
              onClick={handleReviewToggle}
              disabled={saving}
            >
              <Icon
                name={localReviewed ? 'check-circle-fill' : 'check-circle'}
                aria-hidden="true"
              />
            </Button>
          </IconTooltip>
        </div>
      </div>
      {/* The notes editor gets the row's full width, not the text column beside the buttons. */}
      {showNotes && (
        <div className="mt-2 ml-6">
          <Textarea
            rows={2}
            placeholder="Add notes…"
            value={draftNotes}
            onChange={e => setDraftNotes(e.target.value)}
            autoFocus
          />
          {notesError && (
            <div className="text-sm text-destructive mt-1" role="alert">
              {notesError}
            </div>
          )}
          <div className="flex gap-1 mt-1">
            <Button size="sm" onClick={handleSaveNotes} disabled={saving}>
              {saving ? <Spinner animation="border" size="sm" className="mr-1" /> : null}
              Save
            </Button>
            <Button
              variant="outline"
              size="sm"
              onClick={() => {
                setShowNotes(false);
                setDraftNotes(localNotes);
              }}
              disabled={saving}
            >
              Cancel
            </Button>
          </div>
        </div>
      )}
    </div>
  );
};
