import { formatClock, formatDate, formatDateTime } from '@/utils/formatters/time';

import { useEffect, useMemo, useRef, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { Pagination } from '@components/common/Pagination/Pagination';
import { Spinner } from '@components/common/Spinner/Spinner';
import { meService, type AuditLogEntry, type Paged } from '@/features/me/meService';
import {
  AUDIT_KINDS,
  describeAction,
  diffValues,
  kindOf,
  summarize,
} from '@/features/me/auditDiff';
import { useEscapeLayer } from '@utils/useEscapeLayer';
import './AuditLogPanel.css';
import { LockIcon, XIcon } from 'lucide-react';

const PAGE_SIZE = 25;
const SEARCH_DELAY_MS = 300;

function when(at: string): string {
  const time = formatClock(at, { seconds: false });
  if (formatDate(at) === formatDate(Date.now())) return `Today ${time}`;
  return `${formatDate(at, { year: false })} ${time}`;
}

/** The details of one entry: what changed field by field, who, when, what it was about. */
function Details({ entry, onClose }: { entry: AuditLogEntry; onClose: () => void }) {
  const ref = useRef<HTMLElement>(null);
  const [raw, setRaw] = useState(false);
  useEscapeLayer(onClose, { ref });
  const changes = diffValues(entry.before, entry.after);
  const whole = entry.before == null ? 'Added' : entry.after == null ? 'Removed' : null;
  return (
    <aside ref={ref} className="audit-details" aria-labelledby="audit-details-title">
      <div className="audit-details-head">
        <div>
          <div className="audit-details-kind text-[11px] font-bold tracking-[0.04em] uppercase text-[#5925dc]">
            {describeAction(entry.action)}
          </div>
          <h3 id="audit-details-title" className="audit-details-title">
            {summarize(entry)}
          </h3>
        </div>
        <button
          type="button"
          className="audit-details-close flex-none w-7.5 h-7.5 border border-(--tp-border) rounded-[8px] bg-transparent text-inherit"
          onClick={onClose}
          aria-label="Close the details"
        >
          <XIcon aria-hidden="true" />
        </button>
      </div>
      <dl className="audit-details-facts">
        <dt>When</dt>
        <dd>{formatDateTime(entry.at)}</dd>
        <dt>Who</dt>
        <dd>{entry.actor}</dd>
        <dt>About</dt>
        <dd>
          {entry.targetType}
          {entry.targetId && (
            <>
              {' · '}
              <span className="font-mono audit-target wrap-anywhere">{entry.targetId}</span>
            </>
          )}
        </dd>
      </dl>
      <div className="audit-details-section text-[13px] font-semibold">
        {whole ?? 'What changed'}
      </div>
      {changes.length === 0 ? (
        <p className="text-muted-foreground text-sm mb-0">No field changed.</p>
      ) : (
        <div className="audit-details-changes flex flex-col gap-2">
          {changes.map(c => (
            <div
              key={c.field}
              className="audit-change-card py-2.5 px-3 border border-(--tp-border) rounded-[10px] text-[13px]"
            >
              <div className="audit-change-field font-medium text-(--tp-text-muted) mb-1 wrap-anywhere">
                {c.field}
              </div>
              {c.kind === 'changed' ? (
                <div className="audit-change-values">
                  <span className="audit-change-label">Before</span>
                  <span className="audit-old-text">{c.before}</span>
                  <span className="audit-change-label">After</span>
                  <span className="audit-new-text">{c.after}</span>
                </div>
              ) : (
                <div className="audit-change-values">
                  <span className="audit-change-label">
                    {c.kind === 'added' ? (whole ? 'Value' : 'Added') : whole ? 'Value' : 'Removed'}
                  </span>
                  <span
                    className={
                      c.kind === 'added' && !whole
                        ? 'audit-new-text'
                        : c.kind === 'removed' && !whole
                          ? 'audit-old-text'
                          : ''
                    }
                  >
                    {c.after ?? c.before}
                  </span>
                </div>
              )}
            </div>
          ))}
        </div>
      )}
      <Button
        variant="outline"
        size="sm"
        className="self-start"
        onClick={() => setRaw(r => !r)}
        aria-expanded={raw}
      >
        {raw ? 'Hide the raw record' : 'Show the raw record'}
      </Button>
      {raw && (
        <pre className="audit-raw max-h-65 overflow-auto m-0 p-2.5 rounded-[8px] bg-(--tp-bg-subtle) text-[12px]">
          {JSON.stringify(
            { action: entry.action, before: entry.before, after: entry.after },
            null,
            2
          )}
        </pre>
      )}
    </aside>
  );
}

/** Who changed what, when (#915). Newest first, searchable, filterable by kind; a row opens its details. */
export function AuditLogPanel() {
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState('');
  const [query, setQuery] = useState('');
  const [kind, setKind] = useState<string | null>(null);
  const [result, setResult] = useState<Paged<AuditLogEntry> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<number | null>(null);

  useEffect(() => {
    const t = setTimeout(() => {
      setQuery(search.trim());
      setPage(1);
    }, SEARCH_DELAY_MS);
    return () => clearTimeout(t);
  }, [search]);

  const types = useMemo(() => AUDIT_KINDS.find(k => k.key === kind)?.types, [kind]);

  useEffect(() => {
    let active = true;
    meService
      .getAuditLog(page, PAGE_SIZE, query || undefined, types)
      .then(r => {
        if (!active) return;
        setResult(r);
        setError(null);
      })
      .catch(err => {
        if (!active) return;
        // Refused by the caller's roles: say why, so they know whom to ask.
        const msg = (err as { response?: { data?: { message?: string } } })?.response?.data
          ?.message;
        setError(msg ?? "Couldn't load the audit log.");
      });
    return () => {
      active = false;
    };
  }, [page, query, types]);

  const entry = result?.data.find(e => e.id === selected) ?? null;
  const pick = (k: string | null) => {
    setKind(k);
    setPage(1);
    setSelected(null);
  };

  return (
    <div>
      <p className="text-sm text-muted-foreground">
        Every action anyone takes, with who took it: changes to settings, rules, maps and
        permissions, and uploads, deletes, downloads, labels and notes. Refused attempts are kept
        too. Page views are not. With login off the actor is{' '}
        <span className="font-mono">system</span>, because there are no accounts. Select a row for
        the details.
      </p>
      <div className="audit-toolbar">
        <Input
          type="search"
          placeholder="Search by who, action or target…"
          aria-label="Search the audit log"
          value={search}
          onChange={e => setSearch(e.target.value)}
          className="h-8 text-sm"
        />
        <div className="audit-chips flex flex-wrap gap-1.5" role="group" aria-label="Show">
          {[
            { key: null as string | null, label: 'All' },
            ...AUDIT_KINDS.map(k => ({ key: k.key as string | null, label: k.label })),
          ].map(c => (
            <button
              key={c.label}
              type="button"
              className={`audit-chip${kind === c.key ? ' audit-chip-on' : ''}`}
              aria-pressed={kind === c.key}
              onClick={() => pick(c.key)}
            >
              {c.label}
            </button>
          ))}
        </div>
      </div>
      {error && (
        <p className="text-sm text-muted-foreground" data-testid="audit-error">
          <LockIcon aria-hidden="true" className="mr-1" />
          {error}
        </p>
      )}
      {!error && !result && (
        <div className="text-muted-foreground text-sm py-4">
          <Spinner animation="border" size="sm" className="mr-2" />
          Loading…
        </div>
      )}
      {result && result.total === 0 && (
        <p className="text-sm text-muted-foreground">
          {query || kind ? 'No entries match.' : 'No changes recorded yet.'}
        </p>
      )}
      {result && result.total > 0 && (
        <div
          className={`audit-layout${entry ? ' audit-layout-open [grid-template-columns:minmax(0,_1fr)_minmax(320px,_420px)]' : ''}`}
        >
          <div className="audit-table-wrap min-w-0 overflow-x-auto">
            <table className="data-table data-table-sm text-sm align-middle audit-table mb-0">
              <thead>
                <tr>
                  <th scope="col">When</th>
                  <th scope="col">Who</th>
                  <th scope="col">Change</th>
                </tr>
              </thead>
              <tbody>
                {result.data.map(e => (
                  <tr
                    key={e.id}
                    className={e.id === selected ? 'audit-row-on' : undefined}
                    aria-selected={e.id === selected}
                  >
                    <td className="whitespace-nowrap text-muted-foreground">{when(e.at)}</td>
                    <td>{e.actor}</td>
                    <td>
                      <button
                        type="button"
                        className="audit-row-button"
                        onClick={() => setSelected(s => (s === e.id ? null : e.id))}
                      >
                        <span
                          className={`audit-kind flex-none py-[1px] px-2 rounded-[10px] text-[11px] font-semibold bg-[#f1f2f4] text-foreground dark:bg-[#2a2f40] dark:text-[#e2e8f0] audit-kind-${kindOf(e.targetType).toLowerCase()}`}
                        >
                          {kindOf(e.targetType)}
                        </span>
                        {summarize(e)}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
            {result.totalPages > 1 && (
              <Pagination
                currentPage={page}
                totalPages={result.totalPages}
                totalItems={result.total}
                pageSize={PAGE_SIZE}
                onPageChange={p => {
                  setPage(p);
                  setSelected(null);
                }}
                showPageSizeSelector={false}
              />
            )}
          </div>
          {entry && <Details entry={entry} onClose={() => setSelected(null)} />}
        </div>
      )}
    </div>
  );
}
