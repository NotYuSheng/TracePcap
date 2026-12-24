import { formatDateTime } from '@/utils/formatters/time';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Textarea } from '@/components/ui/textarea';
import { Spinner } from '@components/common/Spinner/Spinner';
import { PermissionLock } from '@components/common/PermissionLock';
import { usePermission } from '@/features/me/useMe';
import type { EntityNote } from '@/features/notes/services/entityNotesService';
import { SaveIcon, Trash2Icon } from 'lucide-react';

interface NotesTabProps {
  entityLabel: string;
  displayName: string;
  noteText: string;
  setNoteText: (v: string) => void;
  savedNote: EntityNote | null;
  noteSaving: boolean;
  noteDeleting: boolean;
  noteChanged: boolean;
  onSave: () => void;
  onDelete: () => void;
}

/** Notes tab — global per-entity note editor. */
export function NotesTab({
  entityLabel,
  displayName,
  noteText,
  setNoteText,
  savedNote,
  noteSaving,
  noteDeleting,
  noteChanged,
  onSave,
  onDelete,
}: NotesTabProps) {
  const labels = usePermission('LABEL_HOSTS');
  return (
    <div>
      <p className="text-muted-foreground text-sm mb-2">
        Notes are saved globally for this {entityLabel} and persist across all captures.
      </p>
      <Label htmlFor="entity-note-textarea" className="sr-only">
        Notes for {displayName}
      </Label>
      <Textarea
        id="entity-note-textarea"
        className="mb-2"
        rows={6}
        style={{ fontSize: '0.875rem' }}
        placeholder={`Add notes about ${displayName}…`}
        value={noteText}
        onChange={e => setNoteText(e.target.value)}
      />
      {savedNote && (
        <p className="text-muted-foreground" style={{ fontSize: '0.7rem' }}>
          Last updated: {formatDateTime(savedNote.updatedAt)}
        </p>
      )}
      <div className="flex gap-2">
        <Button
          size="sm"
          onClick={onSave}
          disabled={noteSaving || noteDeleting || !noteChanged || !labels.allowed}
        >
          {noteSaving ? (
            <>
              <Spinner size="sm" className="mr-1" />
              Saving…
            </>
          ) : (
            <>
              <SaveIcon className="mr-1" aria-hidden="true" />
              Save Note
            </>
          )}
        </Button>
        <PermissionLock action="LABEL_HOSTS" className="self-center" />
        {savedNote && (
          <Button
            variant="outline"
            size="sm"
            onClick={onDelete}
            disabled={noteDeleting || noteSaving || !labels.allowed}
            className="text-destructive"
          >
            {noteDeleting ? (
              <Spinner size="sm" />
            ) : (
              <>
                <Trash2Icon className="mr-1" aria-hidden="true" />
                Delete
              </>
            )}
          </Button>
        )}
      </div>
    </div>
  );
}
