import { useEffect, useState } from 'react';
import { Trash2Icon } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { Label } from '@/components/ui/label';
import { Alert } from '@components/common/Alert';
import { InfoHint } from '@components/common/InfoHint';
import { SideDrawer } from '@components/common/SideDrawer';
import { Spinner } from '@components/common/Spinner/Spinner';
import { formatDateTime } from '@/utils/formatters/time';
import { plural } from '@/utils/formatters';
import {
  networkMapEditsService,
  type MapArrangement,
  type NetworkMapEdits,
} from '../services/networkMapEdits';

/**
 * Named arrangements of a capture's network map (#1685): save the map as it is under a name, and
 * apply a saved one later. The map you see stays the one arrangement the export, the report and
 * the next snapshot use; applying one replaces it, and Undo takes it back.
 */
export function MapArrangementsDrawer({
  fileId,
  current,
  canEdit,
  onApply,
  onHide,
}: {
  fileId: string;
  /** The map as shown: what "Save" keeps. */
  current: NetworkMapEdits;
  canEdit: boolean;
  /** Makes a saved arrangement the map (through the map's own save, so Undo works). */
  onApply: (edits: NetworkMapEdits) => void;
  onHide: () => void;
}) {
  const [list, setList] = useState<MapArrangement[] | null>(null);
  const [name, setName] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [rev, setRev] = useState(0);
  const [deleting, setDeleting] = useState<MapArrangement | null>(null);

  useEffect(() => {
    let alive = true;
    networkMapEditsService
      .arrangements(fileId)
      .then(l => alive && setList(l))
      .catch(() => alive && setError("The saved arrangements couldn't be loaded."));
    return () => {
      alive = false;
    };
  }, [fileId, rev]);

  const trimmed = name.trim();
  const replacing = !!list?.some(a => a.name === trimmed);

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!trimmed) return;
    setBusy(true);
    setError(null);
    try {
      await networkMapEditsService.saveArrangement(fileId, trimmed, current);
      setName('');
      setRev(r => r + 1);
    } catch {
      setError("The arrangement couldn't be saved.");
    } finally {
      setBusy(false);
    }
  };

  const apply = async (a: MapArrangement) => {
    setBusy(true);
    setError(null);
    try {
      onApply(await networkMapEditsService.arrangement(fileId, a.id));
      onHide();
    } catch {
      setError(`“${a.name}” couldn't be applied.`);
    } finally {
      setBusy(false);
    }
  };

  const remove = async (a: MapArrangement) => {
    setDeleting(null);
    setBusy(true);
    setError(null);
    try {
      await networkMapEditsService.deleteArrangement(fileId, a.id);
      setRev(r => r + 1);
    } catch {
      setError(`“${a.name}” couldn't be deleted.`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <SideDrawer
      show
      onHide={onHide}
      title={
        <>
          Saved arrangements
          <InfoHint
            id="map-arrangements-info"
            title="Saved arrangements"
            kind="How it works"
            source="this capture's network map"
            docs="features/network-map"
          >
            <p className="mb-2">
              Save the map as it is (its groups, where you moved devices, names and notes) under a
              name, and apply it again later: a working view and one for a briefing, say.
            </p>
            <p className="mb-0">
              The map you see is the one the download, the report and the next snapshot use.
              Applying a saved arrangement replaces it; <strong>Undo move</strong> takes it back.
            </p>
          </InfoHint>
        </>
      }
      titleId="map-arrangements-title"
      footer={
        <Button variant="outline" className="side-drawer-primary" onClick={onHide}>
          Close
        </Button>
      }
    >
      {error && (
        <Alert variant="danger" className="py-2 text-sm mb-3">
          {error}
        </Alert>
      )}
      {canEdit && (
        <form id="map-arrangement-save" onSubmit={save} className="mb-4">
          <Label htmlFor="map-arrangement-name" className="mb-1">
            Save the map as it is
          </Label>
          <div className="flex gap-2">
            <Input
              id="map-arrangement-name"
              value={name}
              maxLength={120}
              placeholder="e.g. For the briefing"
              onChange={e => setName(e.target.value)}
            />
            <Button type="submit" form="map-arrangement-save" disabled={!trimmed || busy}>
              {replacing ? 'Replace' : 'Save'}
            </Button>
          </div>
          {replacing && (
            <p className="text-xs text-muted-foreground mt-1">
              An arrangement has this name: saving replaces it.
            </p>
          )}
        </form>
      )}
      {list === null && !error ? (
        <div className="text-center py-4">
          <Spinner animation="border" size="sm" />
        </div>
      ) : list && list.length === 0 ? (
        <p className="text-sm text-muted-foreground" data-testid="map-arrangements-empty">
          No saved arrangements yet.
        </p>
      ) : (
        <ul className="flex flex-col gap-2" data-testid="map-arrangements">
          {(list ?? []).map(a => (
            <li key={a.id} className="border rounded p-3 flex items-start gap-2">
              <div className="min-w-0 grow">
                <div className="font-semibold">{a.name}</div>
                <div className="text-xs text-muted-foreground">
                  {plural(a.groups, 'group')}, {plural(a.placements, 'moved device')},{' '}
                  {plural(a.notes, 'note')} · saved {formatDateTime(a.savedAt)}
                  {a.savedBy ? ` by ${a.savedBy}` : ''}
                </div>
              </div>
              {canEdit && (
                <>
                  <Button size="sm" variant="outline" disabled={busy} onClick={() => apply(a)}>
                    Apply
                  </Button>
                  <Button
                    size="sm"
                    variant="ghost"
                    disabled={busy}
                    onClick={() => setDeleting(a)}
                    aria-label={`Delete “${a.name}”`}
                  >
                    <Trash2Icon aria-hidden="true" />
                  </Button>
                </>
              )}
            </li>
          ))}
        </ul>
      )}
      <Dialog
        open={!!deleting}
        onOpenChange={open => {
          if (!open) setDeleting(null);
        }}
      >
        <DialogContent aria-describedby={undefined}>
          <DialogHeader>
            <DialogTitle>Delete “{deleting?.name}”?</DialogTitle>
          </DialogHeader>
          <div>
            The saved arrangement goes for everyone. The map as it is now doesn&apos;t change.
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeleting(null)}>
              Cancel
            </Button>
            <Button onClick={() => deleting && remove(deleting)}>Delete</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </SideDrawer>
  );
}
