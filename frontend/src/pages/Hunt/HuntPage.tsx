import { useCallback, useEffect, useMemo, useState } from 'react';
import { useOutletContext } from 'react-router-dom';
import { Button, buttonVariants } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { NativeSelect } from '@/components/ui/native-select';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogFooter,
} from '@/components/ui/dialog';
import { SideDrawer } from '@components/common/SideDrawer';
import { Alert } from '@components/common/Alert';
import { Spinner } from '@components/common/Spinner/Spinner';
import type { AnalysisOutletContext } from '@pages/Analysis/AnalysisPage';
import {
  HUNT_OPS,
  huntService,
  takesValue,
  type HuntDefinition,
  type HuntFilter,
  type HuntResult,
  type HuntSource,
  type SavedHunt,
} from '@/features/hunt/huntService';
import { errorMessage, fieldErrors } from '@/features/detectionRules/detectionRulesService';
import { formatBytes, formatNumber } from '@/utils/formatters';
import { cn } from '@/lib/utils';
import {
  BanIcon,
  BookmarkIcon,
  CheckIcon,
  FunnelIcon,
  PlusIcon,
  Trash2Icon,
  XIcon,
} from 'lucide-react';

const BYTE_MEASURES = new Set(['bytes', 'bytesSent', 'bytesReceived']);

/** Hunts worth a click when the page opens. */
const STARTERS: { label: string; hunt: HuntDefinition }[] = [
  {
    label: 'Top talkers by bytes',
    hunt: {
      source: 'conversations',
      filters: [],
      groupBy: ['srcIp'],
      measures: ['bytes', 'count', 'destinations'],
    },
  },
  {
    label: 'DNS names by queries',
    hunt: { source: 'dns', filters: [], groupBy: ['name'], measures: ['queries', 'servers'] },
  },
  {
    label: 'User agents and who sent them',
    hunt: {
      source: 'userAgents',
      filters: [],
      groupBy: ['userAgent'],
      measures: ['count', 'sources', 'hosts'],
    },
  },
];

const empty = (source = 'conversations'): HuntDefinition => ({
  source,
  filters: [],
  groupBy: [],
  measures: ['count'],
  sortDir: 'desc',
  limit: 100,
});

/**
 * Hunt (#1491): count and add up a capture's facts, grouped and sorted, from a guided builder.
 * Every cell of the answer narrows or excludes on its value; a hunt can be saved and run on any
 * capture. The backend compiles it from its catalogue, so nothing typed here becomes SQL.
 */
export function HuntPage() {
  const { fileId } = useOutletContext<AnalysisOutletContext>();
  const [sources, setSources] = useState<HuntSource[]>([]);
  const [hunt, setHunt] = useState<HuntDefinition>(empty());
  const [result, setResult] = useState<HuntResult | null>(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [problems, setProblems] = useState<Record<string, string>>({});
  const [showSaved, setShowSaved] = useState(false);

  useEffect(() => {
    huntService
      .sources()
      .then(setSources)
      .catch(e => setError(errorMessage(e, 'Couldn’t load what a hunt can ask')));
  }, []);

  const source = useMemo(() => sources.find(s => s.key === hunt.source), [sources, hunt.source]);

  const run = useCallback(
    async (h: HuntDefinition) => {
      setRunning(true);
      setError(null);
      setProblems({});
      try {
        setResult(await huntService.run(fileId, h));
      } catch (e) {
        setResult(null);
        const fields = fieldErrors(e);
        if (fields) setProblems(fields);
        else setError(errorMessage(e, 'The hunt didn’t run'));
      } finally {
        setRunning(false);
      }
    },
    [fileId]
  );

  const runWith = (h: HuntDefinition) => {
    setHunt(h);
    void run(h);
  };

  const setSource = (key: string) => {
    setHunt(empty(key));
    setResult(null);
  };

  const updateFilter = (i: number, patch: Partial<HuntFilter>) =>
    setHunt(h => ({ ...h, filters: h.filters.map((f, j) => (j === i ? { ...f, ...patch } : f)) }));

  const pivot = (column: string, value: string | number | boolean | null, keep: boolean) => {
    const f: HuntFilter =
      value === null
        ? { field: column, op: keep ? 'empty' : 'notEmpty' }
        : { field: column, op: keep ? 'eq' : 'ne', value: String(value) };
    runWith({ ...hunt, filters: [...hunt.filters, f] });
  };

  const sortChoices = [
    ...hunt.groupBy.map(k => ({
      key: k,
      label: source?.fields.find(f => f.key === k)?.label ?? k,
    })),
    ...hunt.measures.map(k => ({
      key: k,
      label: source?.measures.find(m => m.key === k)?.label ?? k,
    })),
  ];

  return (
    <div className="hunt-page">
      <div className="flex justify-between items-center mb-4">
        <div>
          <h4 className="mb-0">Hunt</h4>
          <div className="text-sm text-muted-foreground">
            Count and add up this capture’s facts. Click a value in the answer to narrow to it or
            exclude it.
          </div>
        </div>
        <Button variant="outline" size="sm" onClick={() => setShowSaved(true)}>
          <BookmarkIcon aria-hidden="true" className="mr-1" />
          Saved hunts
        </Button>
      </div>

      {error && (
        <Alert variant="danger" className="py-2">
          {error}
        </Alert>
      )}

      <Card className="mb-4">
        <CardContent>
          <form
            id="hunt-form"
            onSubmit={e => {
              e.preventDefault();
              void run(hunt);
            }}
          >
            <div className="hunt-builder grid gap-x-6 gap-y-4 md:grid-cols-[7rem_1fr]">
              <BuilderRow label="Look at" htmlFor="hunt-source">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <NativeSelect
                    id="hunt-source"
                    size="sm"
                    value={hunt.source}
                    onChange={e => setSource(e.target.value)}
                  >
                    {sources.map(s => (
                      <option key={s.key} value={s.key}>
                        {s.label}
                      </option>
                    ))}
                  </NativeSelect>
                  {source && (
                    <span className="text-sm text-muted-foreground">{source.description}</span>
                  )}
                </div>
              </BuilderRow>

              <BuilderRow label="Group by">
                <div className="flex flex-wrap items-center gap-2">
                  {[0, 1, 2].map(i =>
                    i <= hunt.groupBy.length ? (
                      <NativeSelect
                        key={i}
                        aria-label={i === 0 ? 'Group by' : 'Then by'}
                        size="sm"
                        value={hunt.groupBy[i] ?? ''}
                        onChange={e => {
                          const next = [...hunt.groupBy];
                          if (e.target.value) next[i] = e.target.value;
                          else next.splice(i);
                          setHunt(h => ({ ...h, groupBy: next, sortBy: null }));
                        }}
                      >
                        <option value="">
                          {i === 0 ? 'Nothing: one row of totals' : 'No more'}
                        </option>
                        {source?.fields.map(f => (
                          <option key={f.key} value={f.key}>
                            {i === 0 ? '' : 'then '}
                            {f.label}
                          </option>
                        ))}
                      </NativeSelect>
                    ) : null
                  )}
                </div>
                {problems.groupBy && (
                  <div className="text-sm text-destructive mt-1">{problems.groupBy}</div>
                )}
              </BuilderRow>

              <BuilderRow label="Count" hint="up to 4">
                <ToggleGroup
                  type="multiple"
                  variant="outline"
                  size="sm"
                  spacing={1}
                  aria-label="Count"
                  className="flex-wrap"
                  value={hunt.measures}
                  onValueChange={measures => setHunt(h => ({ ...h, sortBy: null, measures }))}
                >
                  {source?.measures.map(m => {
                    const on = hunt.measures.includes(m.key);
                    return (
                      <ToggleGroupItem
                        key={m.key}
                        value={m.key}
                        disabled={!on && hunt.measures.length >= 4}
                        className="data-[state=on]:border-primary data-[state=on]:bg-primary/10 data-[state=on]:text-primary"
                      >
                        {on && <CheckIcon aria-hidden="true" />}
                        {m.label}
                      </ToggleGroupItem>
                    );
                  })}
                </ToggleGroup>
                {problems.measures && (
                  <div className="text-sm text-destructive mt-1">{problems.measures}</div>
                )}
              </BuilderRow>

              <BuilderRow label="Where">
                {hunt.filters.map((f, i) => {
                  const field = source?.fields.find(x => x.key === f.field);
                  const ops = HUNT_OPS[field?.kind ?? 'TEXT'];
                  return (
                    <div
                      key={i}
                      className="flex gap-2 items-start mb-2 flex-wrap"
                      data-testid="hunt-filter"
                    >
                      <NativeSelect
                        size="sm"
                        aria-label="Field"
                        style={{ maxWidth: 220 }}
                        value={f.field}
                        onChange={e =>
                          updateFilter(i, { field: e.target.value, op: 'eq', value: '' })
                        }
                      >
                        {source?.fields.map(x => (
                          <option key={x.key} value={x.key}>
                            {x.label}
                          </option>
                        ))}
                      </NativeSelect>
                      <NativeSelect
                        size="sm"
                        aria-label="Comparison"
                        style={{ maxWidth: 180 }}
                        value={f.op}
                        onChange={e => updateFilter(i, { op: e.target.value })}
                      >
                        {ops.map(o => (
                          <option key={o.op} value={o.op}>
                            {o.label}
                          </option>
                        ))}
                      </NativeSelect>
                      {takesValue(f.op) &&
                        (field?.kind === 'BOOLEAN' ? (
                          <NativeSelect
                            size="sm"
                            aria-label="Value"
                            style={{ maxWidth: 120 }}
                            value={f.value ?? ''}
                            onChange={e => updateFilter(i, { value: e.target.value })}
                          >
                            <option value="">Pick…</option>
                            <option value="true">yes</option>
                            <option value="false">no</option>
                          </NativeSelect>
                        ) : (
                          <div style={{ minWidth: 220, flex: 1, maxWidth: 360 }}>
                            <Input
                              aria-label="Value"
                              value={f.value ?? ''}
                              aria-invalid={!!problems[`filters[${i}]`]}
                              placeholder={
                                f.op.endsWith('Cidr')
                                  ? '10.0.0.0/8'
                                  : field?.kind === 'NUMBER'
                                    ? '443'
                                    : ''
                              }
                              onChange={e => updateFilter(i, { value: e.target.value })}
                              className="h-8 text-sm"
                            />
                            <p className="field-feedback mt-1 text-sm text-destructive">
                              {problems[`filters[${i}]`]}
                            </p>
                          </div>
                        ))}
                      <Button
                        type="button"
                        variant="outline"
                        size="sm"
                        aria-label="Remove this condition"
                        onClick={() =>
                          setHunt(h => ({ ...h, filters: h.filters.filter((_, j) => j !== i) }))
                        }
                      >
                        <XIcon aria-hidden="true" />
                      </Button>
                    </div>
                  );
                })}
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={!source || hunt.filters.length >= 20}
                  onClick={() =>
                    setHunt(h => ({
                      ...h,
                      filters: [
                        ...h.filters,
                        { field: source!.fields[0].key, op: 'eq', value: '' },
                      ],
                    }))
                  }
                >
                  <PlusIcon aria-hidden="true" className="mr-1" />
                  Add a condition
                </Button>
              </BuilderRow>

              <BuilderRow label="Sort by" htmlFor="hunt-sort">
                <div className="flex flex-wrap items-center gap-2">
                  <NativeSelect
                    id="hunt-sort"
                    size="sm"
                    value={hunt.sortBy ?? hunt.measures[0] ?? ''}
                    onChange={e => setHunt(h => ({ ...h, sortBy: e.target.value || null }))}
                  >
                    {sortChoices.length === 0 && <option value="">First count</option>}
                    {sortChoices.map(c => (
                      <option key={c.key} value={c.key}>
                        {c.label}
                      </option>
                    ))}
                  </NativeSelect>
                  <NativeSelect
                    aria-label="Order"
                    size="sm"
                    value={hunt.sortDir ?? 'desc'}
                    onChange={e =>
                      setHunt(h => ({ ...h, sortDir: e.target.value as 'asc' | 'desc' }))
                    }
                  >
                    <option value="desc">Largest first</option>
                    <option value="asc">Smallest first</option>
                  </NativeSelect>
                  <Label htmlFor="hunt-limit" className="text-sm text-muted-foreground ml-2">
                    Rows
                  </Label>
                  <Input
                    id="hunt-limit"
                    type="number"
                    min={1}
                    max={1000}
                    style={{ width: 90 }}
                    value={hunt.limit ?? 100}
                    aria-invalid={!!problems.limit}
                    onChange={e => setHunt(h => ({ ...h, limit: Number(e.target.value) || 100 }))}
                    className="h-8 text-sm"
                  />
                  <Button type="submit" size="sm" className="ml-auto" disabled={running || !source}>
                    {running ? <Spinner animation="border" size="sm" /> : 'Run'}
                  </Button>
                </div>
              </BuilderRow>
            </div>
          </form>
        </CardContent>
      </Card>

      {!result && !running && (
        <div className="flex gap-2 flex-wrap items-center text-sm">
          <span className="text-muted-foreground">Or start from:</span>
          {STARTERS.map(s => (
            <Button
              variant="outline"
              key={s.label}
              size="sm"
              onClick={() => runWith({ ...empty(), ...s.hunt })}
            >
              {s.label}
            </Button>
          ))}
        </div>
      )}

      {result && <HuntTable result={result} onPivot={pivot} />}

      <SavedHuntsDrawer
        show={showSaved}
        onHide={() => setShowSaved(false)}
        current={hunt}
        onLoad={h => {
          setShowSaved(false);
          runWith(h.definition);
        }}
      />
    </div>
  );
}

/** One line of the builder: its label on the left (above on narrow screens), the controls beside it. */
function BuilderRow({
  label,
  htmlFor,
  hint,
  children,
}: {
  label: string;
  htmlFor?: string;
  hint?: string;
  children: React.ReactNode;
}) {
  return (
    <>
      <div className="pt-1.5 md:text-right">
        {htmlFor ? (
          <Label htmlFor={htmlFor} className="font-semibold md:justify-end">
            {label}
          </Label>
        ) : (
          <div className="text-sm font-semibold">{label}</div>
        )}
        {hint && <div className="text-xs text-muted-foreground">{hint}</div>}
      </div>
      <div className="min-w-0">{children}</div>
    </>
  );
}

function cellText(value: string | number | boolean | null, key: string, role: string): string {
  if (value === null) return '(empty)';
  if (role === 'measure' && typeof value === 'number') {
    return BYTE_MEASURES.has(key) ? formatBytes(value) : formatNumber(value);
  }
  if (typeof value === 'boolean') return value ? 'yes' : 'no';
  return String(value);
}

function HuntTable({
  result,
  onPivot,
}: {
  result: HuntResult;
  onPivot: (column: string, value: string | number | boolean | null, keep: boolean) => void;
}) {
  if (result.rows.length === 0) return <p className="text-muted-foreground">Nothing matched.</p>;
  return (
    <div className="overflow-x-auto">
      <table className="data-table data-table-sm align-middle" data-testid="hunt-results">
        <thead>
          <tr>
            {result.columns.map(c => (
              <th key={c.key} className={c.role === 'measure' ? 'text-right' : undefined}>
                {c.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {result.rows.map((row, r) => (
            <tr key={r}>
              {row.map((v, i) => {
                const c = result.columns[i];
                const text = cellText(v, c.key, c.role);
                if (c.role === 'measure') {
                  return (
                    <td key={c.key} className="text-right font-mono">
                      {text}
                    </td>
                  );
                }
                return (
                  <td key={c.key} className="break-words hunt-cell">
                    <span className={v === null ? 'text-muted-foreground' : undefined}>{text}</span>
                    <span className="ml-1 whitespace-nowrap">
                      <button
                        type="button"
                        className={cn(buttonVariants({ variant: 'link', size: 'sm' }), 'p-0 px-1')}
                        aria-label={`Only ${c.label.toLowerCase()} = ${text}`}
                        onClick={() => onPivot(c.key, v, true)}
                      >
                        <FunnelIcon aria-hidden="true" />
                      </button>
                      <button
                        type="button"
                        className={cn(
                          buttonVariants({ variant: 'link', size: 'sm' }),
                          'p-0 px-1 text-destructive'
                        )}
                        aria-label={`Exclude ${c.label.toLowerCase()} = ${text}`}
                        onClick={() => onPivot(c.key, v, false)}
                      >
                        <BanIcon aria-hidden="true" />
                      </button>
                    </span>
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
      {result.truncated && (
        <div className="text-sm text-muted-foreground">
          More matched than shown: raise Rows, or narrow the hunt.
        </div>
      )}
      {result.rows.length > 0 && (
        <div className="text-sm text-muted-foreground">
          <FunnelIcon aria-hidden="true" /> narrows to a value,{' '}
          <BanIcon aria-hidden="true" className="text-destructive" /> excludes it.
        </div>
      )}
    </div>
  );
}

function SavedHuntsDrawer({
  show,
  onHide,
  current,
  onLoad,
}: {
  show: boolean;
  onHide: () => void;
  current: HuntDefinition;
  onLoad: (h: SavedHunt) => void;
}) {
  const [saved, setSaved] = useState<SavedHunt[]>([]);
  const [name, setName] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<SavedHunt | null>(null);

  const load = useCallback(() => {
    huntService
      .saved()
      .then(setSaved)
      .catch(e => setError(errorMessage(e, 'Couldn’t load saved hunts')));
  }, []);

  useEffect(() => {
    if (show) load();
  }, [show, load]);

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await huntService.save(name.trim(), current);
      setName('');
      setError(null);
      load();
    } catch (err) {
      setError(errorMessage(err, 'Couldn’t save the hunt'));
    }
  };

  const remove = async () => {
    if (!deleting) return;
    try {
      await huntService.remove(deleting.id);
      load();
    } catch (err) {
      setError(errorMessage(err, 'Couldn’t delete the hunt'));
    } finally {
      setDeleting(null);
    }
  };

  return (
    <>
      <SideDrawer
        show={show}
        onHide={onHide}
        title="Saved hunts"
        titleId="saved-hunts-title"
        footer={
          <>
            <Button variant="secondary" onClick={onHide}>
              Close
            </Button>
            <Button type="submit" form="save-hunt-form" disabled={!name.trim()}>
              Save this hunt
            </Button>
          </>
        }
      >
        {error && (
          <Alert variant="danger" className="py-2">
            {error}
          </Alert>
        )}
        <form id="save-hunt-form" onSubmit={e => void save(e)} className="mb-6">
          <Label htmlFor="hunt-name" className="font-semibold">
            Save the hunt on this page as
          </Label>
          <Input
            id="hunt-name"
            value={name}
            maxLength={200}
            placeholder="e.g. Top talkers to 443"
            onChange={e => setName(e.target.value)}
          />
          <div className="text-sm text-muted-foreground mt-1">
            A saved hunt runs on any capture.
          </div>
        </form>
        {saved.length === 0 ? (
          <p className="text-sm text-muted-foreground">None saved yet.</p>
        ) : (
          <ul className="list-none pl-0" data-testid="saved-hunts">
            {saved.map(h => (
              <li key={h.id} className="flex items-center gap-2 border rounded p-2 mb-2">
                <div className="grow min-w-0">
                  <div className="font-semibold truncate">{h.name}</div>
                  {h.createdBy && (
                    <div className="text-sm text-muted-foreground">by {h.createdBy}</div>
                  )}
                </div>
                <Button variant="outline" size="sm" onClick={() => onLoad(h)}>
                  Run here
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  aria-label={`Delete ${h.name}`}
                  onClick={() => setDeleting(h)}
                  className="text-destructive"
                >
                  <Trash2Icon aria-hidden="true" />
                </Button>
              </li>
            ))}
          </ul>
        )}
      </SideDrawer>
      <Dialog
        open={!!deleting}
        onOpenChange={open => {
          if (!open) setDeleting(null);
        }}
      >
        <DialogContent className="sm:max-w-sm" aria-describedby={undefined}>
          <DialogHeader>
            <DialogTitle>Delete hunt?</DialogTitle>
          </DialogHeader>
          <div>“{deleting?.name}” will be gone for everyone.</div>
          <DialogFooter>
            <Button variant="secondary" onClick={() => setDeleting(null)}>
              Keep it
            </Button>
            <Button variant="destructive" onClick={() => void remove()}>
              Delete
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
