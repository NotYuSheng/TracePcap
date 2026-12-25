import { formatDateTime, fromZonedInputValue, toMs } from '@/utils/formatters/time';

import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { Pagination } from '@components/common/Pagination/Pagination';
import { ChangeList } from '@/components/monitor/ChangeList';
import { changeSummary } from '@/features/monitor/utils/describeChange';
import { CapturePane } from './CapturePane';
import type { ChangeEvent, NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import type {
  NetworkAnnotation,
  NetworkExternalEvent,
} from '@/features/insights/types/insights.types';
import { formatBytes, formatSpan } from '@/utils/formatters';
import './NetworkTimeline.css';
import { CalendarDaysIcon, StickyNoteIcon } from 'lucide-react';

type Filter = 'all' | 'changes' | 'captures' | 'notes';

/** A capture with this many changes or fewer lists them; more start as a one-line summary. */
const INLINE_CHANGES = 3;
/** Entries per page; pages (and the search box) appear only past this many. */
const PAGE_SIZE = 20;

/** The text an entry is found by: a capture's file name, an event's title and description, a note. */
function entryText(e: Entry): string {
  if (e.kind === 'capture') return e.snapshot.fileName;
  if (e.kind === 'event') return `${e.event.title} ${e.event.description ?? ''}`;
  return e.note.body;
}

interface NetworkTimelineProps {
  networkId: string;
  snapshots: NetworkSnapshot[];
  changeEvents: ChangeEvent[];
  externalEvents: NetworkExternalEvent[];
  annotations: NetworkAnnotation[];
  onPatchChange: (
    eventId: string,
    patch: { reviewed?: boolean; notes?: string | null }
  ) => Promise<void>;
  onSnapshotUpdated: (updated: NetworkSnapshot) => void;
  /** The network's order or changes moved (a capture's time was corrected): reload them. */
  onTimelineChanged?: () => void;
  /** Opens the Story tab on one capture. */
  onOpenStory?: (snapshotId: string) => void;
  onAddNote: () => void;
  onAddEvent: () => void;
  onManage: () => void;
}

type Entry =
  | { kind: 'capture'; at: number; snapshot: NetworkSnapshot; index: number }
  | { kind: 'event'; at: number; event: NetworkExternalEvent }
  | { kind: 'note'; at: number; note: NetworkAnnotation };

const when = (ms: number) => formatDateTime(ms, { seconds: false });
const timeOf = (s: NetworkSnapshot) => toMs(s.startTime ?? s.addedAt) ?? 0;

/**
 * Everything that happened to the network on one time axis: each capture with the changes it
 * brought, outside events, and notes. Beside it, the network map at the picked capture, compared
 * with the capture before.
 */
export function NetworkTimeline({
  networkId,
  snapshots,
  changeEvents,
  externalEvents,
  annotations,
  onPatchChange,
  onSnapshotUpdated,
  onTimelineChanged,
  onOpenStory,
  onAddNote,
  onAddEvent,
  onManage,
}: NetworkTimelineProps) {
  const ordered = useMemo(
    () => [...snapshots].sort((a, b) => a.snapshotOrder - b.snapshotOrder),
    [snapshots]
  );
  const [pickedId, setPickedId] = useState<string | null>(null);
  const [filter, setFilter] = useState<Filter>('all');
  const [query, setQuery] = useState('');
  // A window of days to look at (#359), on the display clock; empty = open-ended.
  const [fromDay, setFromDay] = useState('');
  const [toDay, setToDay] = useState('');
  const [page, setPage] = useState(1);
  const [openChanges, setOpenChanges] = useState<Set<string>>(new Set());
  const navigate = useNavigate();
  const picked = ordered.find(s => s.id === pickedId) ?? ordered[ordered.length - 1] ?? null;
  const pickedIndex = picked ? ordered.indexOf(picked) : -1;
  const previous = pickedIndex > 0 ? ordered[pickedIndex - 1] : null;

  const changesBy = useMemo(() => {
    const m = new Map<string, ChangeEvent[]>();
    for (const e of changeEvents) m.set(e.toSnapshotId, [...(m.get(e.toSnapshotId) ?? []), e]);
    return m;
  }, [changeEvents]);
  const notesBy = useMemo(() => {
    const m = new Map<string, NetworkAnnotation[]>();
    for (const n of annotations)
      if (n.snapshotId) m.set(n.snapshotId, [...(m.get(n.snapshotId) ?? []), n]);
    return m;
  }, [annotations]);

  const entries = useMemo(() => {
    const all: Entry[] = [
      ...ordered.map((snapshot, index) => ({
        kind: 'capture' as const,
        at: timeOf(snapshot),
        snapshot,
        index,
      })),
      ...externalEvents.map(event => ({
        kind: 'event' as const,
        at: new Date(event.eventTime).getTime(),
        event,
      })),
      ...annotations
        .filter(n => !n.snapshotId)
        .map(note => ({ kind: 'note' as const, at: new Date(note.createdAt).getTime(), note })),
    ];
    return all.sort((a, b) => b.at - a.at);
  }, [ordered, externalEvents, annotations]);

  const counts = {
    changes: changeEvents.length,
    captures: ordered.length,
    notes: externalEvents.length + annotations.length,
  };
  const q = query.trim().toLowerCase();
  const byKind = entries.filter(e => {
    if (filter === 'all') return true;
    if (filter === 'captures') return e.kind === 'capture';
    if (filter === 'changes')
      return e.kind === 'capture' && (changesBy.get(e.snapshot.id)?.length ?? 0) > 0;
    return e.kind !== 'capture' || (notesBy.get(e.snapshot.id)?.length ?? 0) > 0;
  });
  const fromMs = fromDay ? Date.parse(fromZonedInputValue(`${fromDay}T00:00:00`)) : -Infinity;
  const windowEnd = toDay ? Date.parse(fromZonedInputValue(`${toDay}T23:59:59`)) + 999 : Infinity;
  const inWindow =
    fromDay || toDay ? byKind.filter(e => e.at >= fromMs && e.at <= windowEnd) : byKind;
  const matching = q ? inWindow.filter(e => entryText(e).toLowerCase().includes(q)) : inWindow;
  // Pages and search only once there are enough entries to need them.
  const paged = entries.length > PAGE_SIZE;
  const pages = Math.max(1, Math.ceil(matching.length / PAGE_SIZE));
  const current = Math.min(page, pages);
  const shown = paged ? matching.slice((current - 1) * PAGE_SIZE, current * PAGE_SIZE) : matching;
  /** Pick a capture and turn to the page that holds it, so the picked entry is never off-page. */
  const pickCapture = (id: string) => {
    setPickedId(id);
    const at = matching.findIndex(e => e.kind === 'capture' && e.snapshot.id === id);
    if (at >= 0) setPage(Math.floor(at / PAGE_SIZE) + 1);
  };

  const chip = (key: Filter, label: string, count?: number) => (
    <button
      type="button"
      className={`nt-chip${filter === key ? ' active' : ''}`}
      aria-pressed={filter === key}
      onClick={() => {
        setFilter(key);
        setPage(1);
      }}
    >
      {label}
      {count !== undefined && <span className="nt-chip-count">{count}</span>}
    </button>
  );

  return (
    <div className="nt">
      <Card className="nt-list-card">
        <div className="nt-list-head">
          <div className="nt-chips" role="group" aria-label="Show">
            {chip('all', 'All')}
            {chip('changes', 'Changes', counts.changes)}
            {chip('captures', 'Captures', counts.captures)}
            {chip('notes', 'Notes and events', counts.notes)}
          </div>
          <div className="nt-actions">
            <Button variant="outline" size="sm" onClick={onAddNote}>
              <StickyNoteIcon aria-hidden="true" className="mr-1" />
              Note
            </Button>
            <Button variant="outline" size="sm" onClick={onAddEvent}>
              <CalendarDaysIcon aria-hidden="true" className="mr-1" />
              Outside event
            </Button>
            <Button variant="link" size="sm" className="p-0" onClick={onManage}>
              Manage captures
            </Button>
          </div>
        </div>
        {ordered.length > 1 && (
          <div className="nt-window flex flex-wrap items-center gap-2 px-3 pt-2 text-sm">
            <Label htmlFor="nt-from" className="text-muted-foreground">
              From
            </Label>
            <Input
              id="nt-from"
              type="date"
              value={fromDay}
              max={toDay || undefined}
              onChange={e => {
                setFromDay(e.target.value);
                setPage(1);
              }}
              className="h-8 w-auto text-sm"
            />
            <Label htmlFor="nt-to" className="text-muted-foreground">
              to
            </Label>
            <Input
              id="nt-to"
              type="date"
              value={toDay}
              min={fromDay || undefined}
              onChange={e => {
                setToDay(e.target.value);
                setPage(1);
              }}
              className="h-8 w-auto text-sm"
            />
            {(fromDay || toDay) && (
              <Button
                variant="link"
                size="sm"
                className="p-0 h-auto"
                onClick={() => {
                  setFromDay('');
                  setToDay('');
                  setPage(1);
                }}
              >
                Any time
              </Button>
            )}
          </div>
        )}
        {paged && (
          <div className="nt-search">
            <Input
              type="search"
              placeholder="Search: capture name, event, note…"
              aria-label="Search the timeline"
              value={query}
              onChange={e => {
                setQuery(e.target.value);
                setPage(1);
              }}
              className="h-8 text-sm"
            />
          </div>
        )}
        <ol className="nt-list">
          {shown.length === 0 && (
            <li className="nt-empty">
              {ordered.length === 0
                ? 'Add a capture of this network to start its timeline.'
                : 'Nothing matches.'}
            </li>
          )}
          {shown.map(e => {
            if (e.kind === 'capture') {
              const s = e.snapshot;
              const changes = changesBy.get(s.id) ?? [];
              const notes = notesBy.get(s.id) ?? [];
              const isPicked = picked?.id === s.id;
              const span =
                s.startTime && s.endTime
                  ? formatSpan(new Date(s.endTime).getTime() - new Date(s.startTime).getTime())
                  : null;
              return (
                <li key={`c-${s.id}`} className={`nt-entry nt-capture${isPicked ? ' picked' : ''}`}>
                  <button
                    type="button"
                    className="nt-capture-pick"
                    aria-pressed={isPicked}
                    aria-label={`Show ${s.fileName} on the map`}
                    onClick={() => pickCapture(s.id)}
                  >
                    <span className="nt-when">{when(e.at)}</span>
                    <span className="nt-title">{s.fileName}</span>
                    <span className="nt-meta">
                      {[
                        s.packetCount != null && `${s.packetCount.toLocaleString()} packets`,
                        s.totalBytes != null && formatBytes(s.totalBytes),
                        span,
                        e.index === 0 && 'the baseline',
                      ]
                        .filter(Boolean)
                        .join(' · ')}
                    </span>
                  </button>
                  {changes.length > 0 && (
                    <div className="nt-changes">
                      {changes.length <= INLINE_CHANGES || openChanges.has(s.id) ? (
                        <ChangeList
                          events={changes}
                          snapshots={snapshots}
                          onPatch={onPatchChange}
                          compact
                          pageSize={6}
                        />
                      ) : (
                        <>
                          <p className="nt-change-summary">{changeSummary(changes)}</p>
                          <Button
                            variant="link"
                            size="sm"
                            className="nt-link"
                            onClick={() => setOpenChanges(prev => new Set(prev).add(s.id))}
                          >
                            Show the {changes.length.toLocaleString()} changes
                          </Button>
                        </>
                      )}
                    </div>
                  )}
                  {notes.map(n => (
                    <p key={n.id} className="nt-attached-note">
                      <StickyNoteIcon aria-hidden="true" className="mr-1" />
                      {n.body}
                    </p>
                  ))}
                  <div className="nt-capture-links">
                    <Button
                      variant="link"
                      size="sm"
                      className="nt-link"
                      onClick={() => navigate(`/analysis/${s.fileId}`)}
                    >
                      Open the capture
                    </Button>
                  </div>
                </li>
              );
            }
            if (e.kind === 'event') {
              return (
                <li key={`e-${e.event.id}`} className="nt-entry nt-event">
                  <span className="nt-when">{when(e.at)}</span>
                  <span className="nt-tag">Outside event</span>
                  <span className="nt-title">{e.event.title}</span>
                  {e.event.description && <span className="nt-meta">{e.event.description}</span>}
                </li>
              );
            }
            return (
              <li key={`n-${e.note.id}`} className="nt-entry nt-note">
                <span className="nt-when">{when(e.at)}</span>
                <span className="nt-tag">Note</span>
                <span className="nt-body">{e.note.body}</span>
              </li>
            );
          })}
        </ol>
        {paged && pages > 1 && (
          <div className="nt-pages">
            <Pagination
              currentPage={current}
              totalPages={pages}
              totalItems={matching.length}
              pageSize={PAGE_SIZE}
              onPageChange={setPage}
              compact
            />
          </div>
        )}
      </Card>

      {picked ? (
        <CapturePane
          networkId={networkId}
          snapshot={picked}
          previous={previous}
          index={pickedIndex}
          total={ordered.length}
          onStep={delta => pickCapture(ordered[pickedIndex + delta].id)}
          snapshots={snapshots}
          changeEvents={changeEvents}
          onPatchChange={onPatchChange}
          onSnapshotUpdated={onSnapshotUpdated}
          onTimelineChanged={onTimelineChanged}
          onOpenStory={onOpenStory}
        />
      ) : (
        <Card className="nt-map-card">
          <CardContent>
            <p className="text-muted-foreground mb-0">
              A capture's map and details show here once the network has one.
            </p>
          </CardContent>
        </Card>
      )}
    </div>
  );
}
