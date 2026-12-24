import { useEffect, useMemo, useRef, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { NativeSelect } from '@/components/ui/native-select';
import { SideDrawer } from '@components/common/SideDrawer';
import { Alert } from '@components/common/Alert';
import type { GroupNode } from '../services/networkGroups';
import type { NetworkMapEdits } from '../services/networkMapEdits';
import './NetworkMapGroupsModal.css';

interface Props {
  /** The map's groups as shown, with the analyst's edits applied. */
  tops: GroupNode[];
  edits: NetworkMapEdits;
  /** The group to open on (a box's name was clicked on the map). */
  focus?: string;
  canEdit: boolean;
  cannotEditReason?: string;
  onChange: (next: NetworkMapEdits) => void;
  onHide: () => void;
}

interface Row {
  group: GroupNode;
  depth: number;
  path: string;
  count: number;
}

function countOf(g: GroupNode): number {
  return g.nodeIds.length + g.children.reduce((n, c) => n + countOf(c), 0);
}

function flatten(tops: GroupNode[]): Row[] {
  const out: Row[] = [];
  const walk = (g: GroupNode, depth: number, path: string[]) => {
    const p = [...path, g.label];
    out.push({ group: g, depth, path: p.join(' › '), count: countOf(g) });
    g.children.forEach(c => walk(c, depth + 1, p));
  };
  tops.forEach(t => walk(t, 0, []));
  return out;
}

/** An id for a new group of the analyst's (crypto.randomUUID needs a secure context, which a LAN deployment may not be). */
function newGroupId(): string {
  return `user:${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`;
}

/**
 * The network map's groups, as a list: add a group of your own inside any group that holds
 * groups, rename any group, give it a note, delete one of your own. The keyboard path to every
 * group edit; clicking a box's name on the map opens it on that group.
 */
export function NetworkMapGroupsModal({
  tops,
  edits,
  focus,
  canEdit,
  cannotEditReason,
  onChange,
  onHide,
}: Props) {
  const rows = useMemo(() => flatten(tops), [tops]);
  const containers = rows.filter(r => r.group.children.length > 0);
  const [editing, setEditing] = useState<string | null>(focus ?? null);
  const [draftName, setDraftName] = useState('');
  const [draftNote, setDraftNote] = useState('');
  const [newName, setNewName] = useState('');
  const [newParent, setNewParent] = useState(
    containers.find(r => r.group.kind === 'network')?.group.id ?? containers[0]?.group.id ?? ''
  );
  const focusRef = useRef<HTMLLIElement>(null);

  // Open the edit form of the group we came for, and bring it into view.
  useEffect(() => {
    if (!focus) return;
    const row = rows.find(r => r.group.id === focus);
    if (row) startEdit(row.group);
    requestAnimationFrame(() => focusRef.current?.scrollIntoView({ block: 'center' }));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focus]);

  function startEdit(g: GroupNode) {
    setEditing(g.id);
    setDraftName(g.label);
    setDraftNote(g.note ?? '');
  }

  const isUser = (id: string) => edits.groups.some(u => u.id === id);

  function save(g: GroupNode) {
    const name = draftName.trim();
    const note = draftNote.trim();
    const next: NetworkMapEdits = {
      ...edits,
      names: { ...edits.names },
      notes: { ...edits.notes },
    };
    if (isUser(g.id)) {
      if (name) next.groups = edits.groups.map(u => (u.id === g.id ? { ...u, name } : u));
    } else {
      // An automatic group: a name of its own, or (cleared, or back to the automatic one) none.
      const automatic = g.autoLabel ?? g.label;
      if (!name || name === automatic) delete next.names[g.id];
      else next.names[g.id] = name;
    }
    if (note) next.notes[g.id] = note;
    else delete next.notes[g.id];
    onChange(next);
    setEditing(null);
  }

  function remove(id: string) {
    const placements = Object.fromEntries(
      Object.entries(edits.placements).filter(([, to]) => to !== id)
    );
    const names = { ...edits.names };
    const notes = { ...edits.notes };
    delete names[id];
    delete notes[id];
    onChange({ ...edits, groups: edits.groups.filter(u => u.id !== id), placements, names, notes });
    if (editing === id) setEditing(null);
  }

  function add() {
    const name = newName.trim();
    if (!name || !newParent) return;
    onChange({
      ...edits,
      groups: [...edits.groups, { id: newGroupId(), name, parentId: newParent }],
    });
    setNewName('');
  }

  return (
    <SideDrawer
      show
      onHide={onHide}
      title="Network map groups"
      titleId="nm-groups-title"
      className="nm-groups-drawer"
      footer={
        <Button variant="outline" className="side-drawer-primary" onClick={onHide}>
          Close
        </Button>
      }
    >
      {!canEdit && (
        <Alert variant="info" className="mb-4">
          {cannotEditReason ?? "You can't edit this network map."}
        </Alert>
      )}
      <p className="text-muted-foreground text-sm mb-4">
        Rename a group or give it a note: both show on the map and in the draw.io download. Add a
        group of your own, then drag devices into it on the map.
      </p>

      <form
        className="nm-add flex flex-wrap items-end gap-3 p-3 mb-4 border border-(--tp-border) rounded-[8px]"
        onSubmit={e => {
          e.preventDefault();
          add();
        }}
      >
        <div className="nm-add-name [flex:1_1_220px]">
          <Label htmlFor="nm-new-name">New group</Label>
          <Input
            id="nm-new-name"
            value={newName}
            onChange={e => setNewName(e.target.value)}
            placeholder="e.g. Payments (PCI scope)"
            maxLength={120}
            disabled={!canEdit}
          />
        </div>
        <div className="nm-add-parent [flex:2_1_300px] min-w-0">
          <Label htmlFor="nm-new-parent">Inside</Label>
          <NativeSelect
            id="nm-new-parent"
            value={newParent}
            onChange={e => setNewParent(e.target.value)}
            disabled={!canEdit}
          >
            {containers.map(r => (
              <option key={r.group.id} value={r.group.id}>
                {r.path}
              </option>
            ))}
          </NativeSelect>
        </div>
        <Button type="submit" disabled={!canEdit || !newName.trim() || !newParent}>
          Add group
        </Button>
      </form>

      <ul
        className="nm-tree list-none m-0 p-0 border border-(--tp-border) rounded-[8px]"
        aria-label="Groups"
      >
        {rows.map(r => {
          const g = r.group;
          const mine = isUser(g.id);
          const open = editing === g.id;
          return (
            <li
              key={g.id}
              ref={g.id === focus ? focusRef : undefined}
              className={`nm-row${open ? ' nm-row-open bg-[rgba(89,_37,_220,_0.05)]' : ''}`}
              style={{ paddingLeft: `${r.depth * 18 + 8}px` }}
            >
              {open ? (
                <form
                  className="nm-edit flex-1 flex flex-col gap-2"
                  onSubmit={e => {
                    e.preventDefault();
                    save(g);
                  }}
                >
                  <div>
                    <Label htmlFor={`nm-name-${g.id}`}>Name</Label>
                    <Input
                      id={`nm-name-${g.id}`}
                      value={draftName}
                      onChange={e => setDraftName(e.target.value)}
                      maxLength={120}
                      autoFocus
                      disabled={!canEdit}
                    />
                    {g.autoLabel && (
                      <p className="mt-1 block text-xs text-muted-foreground">
                        Automatic name: {g.autoLabel}. Clear the field to go back to it.
                      </p>
                    )}
                  </div>
                  <div>
                    <Label htmlFor={`nm-note-${g.id}`}>Note</Label>
                    <Textarea
                      id={`nm-note-${g.id}`}
                      rows={2}
                      value={draftNote}
                      onChange={e => setDraftNote(e.target.value)}
                      maxLength={2000}
                      placeholder="Owner, location, purpose…"
                      disabled={!canEdit}
                    />
                  </div>
                  <div className="nm-edit-actions flex gap-2">
                    <Button type="submit" size="sm" disabled={!canEdit}>
                      Save
                    </Button>
                    <Button
                      variant="outline"
                      type="button"
                      size="sm"
                      onClick={() => setEditing(null)}
                    >
                      Cancel
                    </Button>
                  </div>
                </form>
              ) : (
                <>
                  <div className="nm-row-main flex-1 min-w-0 flex flex-col gap-0.5">
                    <span className="nm-row-name font-semibold wrap-anywhere">
                      {g.label}
                      {mine && (
                        <span className="nm-badge ml-2 py-[1px] px-2 rounded-[10px] bg-[rgba(89,_37,_220,_0.12)] text-[#3b1891] text-[11px] font-medium dark:text-[#c9b8ff]">
                          Your group
                        </span>
                      )}
                    </span>
                    <span className="nm-row-meta text-[12px] text-(--tp-text-muted)">
                      {r.count} {r.count === 1 ? 'device' : 'devices'}
                      {g.autoLabel && ` · renamed from ${g.autoLabel}`}
                    </span>
                    {g.note && (
                      <span className="nm-row-note text-[12px] italic text-(--tp-text-muted) wrap-anywhere">
                        {g.note}
                      </span>
                    )}
                  </div>
                  <div className="nm-row-actions flex gap-1 flex-none">
                    <Button
                      variant="link"
                      size="sm"
                      onClick={() => startEdit(g)}
                      disabled={!canEdit}
                      aria-label={`Edit ${g.label}`}
                    >
                      Edit
                    </Button>
                    {mine && (
                      <Button
                        variant="link"
                        size="sm"
                        className="text-destructive"
                        onClick={() => remove(g.id)}
                        disabled={!canEdit}
                        aria-label={`Delete ${g.label}`}
                      >
                        Delete
                      </Button>
                    )}
                  </div>
                </>
              )}
            </li>
          );
        })}
      </ul>
    </SideDrawer>
  );
}
