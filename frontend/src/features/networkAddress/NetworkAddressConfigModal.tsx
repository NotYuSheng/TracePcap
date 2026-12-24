import { useEffect, useMemo, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { Check } from '@components/common/Check';
import { Alert } from '@components/common/Alert';
import { SideDrawer } from '@components/common/SideDrawer';
import { Spinner } from '@components/common/Spinner/Spinner';
import { usePermission } from '@/features/me/useMe';
import {
  networkSource,
  type AddressEntry,
  type AddressEntryInput,
  type AddressKind,
  type AddressSource,
} from './networkAddressService';
import { PlusIcon } from 'lucide-react';

interface KindConfig {
  kind: AddressKind;
  title: string;
  /** What the value column is called. */
  valueLabel: string;
  intro: string;
}

const KINDS: KindConfig[] = [
  {
    kind: 'subnets',
    title: 'Subnet labels',
    valueLabel: 'Label',
    intro: 'Names for address ranges, shown in the subnet views and used for staleness checks.',
  },
  {
    kind: 'custom-private-ranges',
    title: 'Internal / external ranges',
    valueLabel: 'Treat as',
    intro:
      'Ranges forced to count as internal or external, overriding the usual private-address rules.',
  },
  {
    kind: 'ip-org-rules',
    title: 'Organisations',
    valueLabel: 'Organisation',
    intro:
      'Network labels: which organisation owns a range. A labelled range shows as that organisation in the Overview’s “Where the traffic goes”, ahead of its ISP.',
  },
];

function apiMessage(err: unknown): string | null {
  return (err as { response?: { data?: { message?: string } } })?.response?.data?.message ?? null;
}

function valueOf(e: AddressEntry, kind: AddressKind): string {
  if (kind === 'custom-private-ranges')
    return e.classification === 'PUBLIC' ? 'External' : 'Internal';
  return e.label ?? '';
}

interface Props {
  show: boolean;
  networkId: string;
  networkName: string;
  onHide: () => void;
  /** Called after any change, so the page can refresh what it shows. */
  onChanged?: () => void;
}

/**
 * A network's address configuration (#915 phase 4): subnet labels, internal/external ranges and
 * organisations. Each list is the shared default with this network's own entries layered on top,
 * per CIDR: override a default entry here, hide it here, add one only this network has, or revert
 * to the default.
 */
export function NetworkAddressConfigModal({
  show,
  networkId,
  networkName,
  onHide,
  onChanged,
}: Props) {
  const source = useMemo(() => networkSource(networkId), [networkId]);
  return (
    <SideDrawer
      show={show}
      onHide={onHide}
      title={<>Address configuration · {networkName}</>}
      titleId="network-address-title"
      wide
    >
      <div style={{ fontSize: '0.85rem' }}>
        <p className="text-muted-foreground text-sm">
          Each list starts from the shared default, which applies to every network. Entries you set
          here apply in this network only, to its existing snapshots too: override a default entry,
          hide it, or add one only this network has.
        </p>
        <AddressTabs source={source} idPrefix="network-address" onChanged={onChanged} />
      </div>
    </SideDrawer>
  );
}

/**
 * The three address lists as tabs, over a network's layer or the shared default.
 */
export function AddressTabs({
  source,
  idPrefix,
  onChanged,
}: {
  source: AddressSource;
  idPrefix: string;
  onChanged?: () => void;
}) {
  const [active, setActive] = useState<AddressKind>('subnets');
  return (
    <>
      {/* SGDS buttons as the tabs: plain nav-tabs inside a card body collapse to zero width in
          this theme and the panel covers them, so the lists couldn't be reached. */}
      <div className="flex flex-wrap gap-2 mb-4" role="tablist" aria-label="Address lists">
        {KINDS.map(k => (
          <Button
            key={k.kind}
            type="button"
            size="sm"
            role="tab"
            id={`${idPrefix}-tab-${k.kind}`}
            aria-selected={active === k.kind}
            aria-controls={`${idPrefix}-panel-${k.kind}`}
            variant={active === k.kind ? 'default' : 'outline'}
            onClick={() => setActive(k.kind)}
          >
            {k.title}
          </Button>
        ))}
      </div>
      <div
        role="tabpanel"
        id={`${idPrefix}-panel-${active}`}
        aria-labelledby={`${idPrefix}-tab-${active}`}
      >
        <AddressList
          key={active}
          config={KINDS.find(k => k.kind === active)!}
          source={source}
          onChanged={onChanged}
        />
      </div>
    </>
  );
}

function AddressList({
  config,
  source,
  onChanged,
}: {
  config: KindConfig;
  source: AddressSource;
  onChanged?: () => void;
}) {
  const { kind } = config;
  const inNetwork = source.mode === 'network';
  const { allowed, reason } = usePermission(source.permission);
  const [entries, setEntries] = useState<AddressEntry[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [search, setSearch] = useState('');
  const [editing, setEditing] = useState<{ entry?: AddressEntry } | null>(null);

  const [reloadKey, setReloadKey] = useState(0);
  const load = () => setReloadKey(k => k + 1);
  useEffect(() => {
    let alive = true;
    source
      .list(kind)
      .then(r => {
        if (!alive) return;
        setEntries(r);
        setError(null);
      })
      .catch(() => {
        if (alive) setError("Couldn't load this list.");
      });
    return () => {
      alive = false;
    };
  }, [source, kind, reloadKey]);

  const shown = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!entries) return [];
    if (!q) return entries;
    return entries.filter(
      e => e.cidr.toLowerCase().includes(q) || valueOf(e, kind).toLowerCase().includes(q)
    );
  }, [entries, search, kind]);

  const run = async (fn: () => Promise<unknown>, failure: string) => {
    setActionError(null);
    try {
      await fn();
      load();
      onChanged?.();
    } catch (e) {
      setActionError(apiMessage(e) ?? failure);
    }
  };

  if (error) return <Alert variant="danger">{error}</Alert>;
  if (!entries) {
    return (
      <div className="text-muted-foreground text-sm flex items-center gap-2">
        <Spinner size="sm" /> Loading…
      </div>
    );
  }

  return (
    <div data-testid={`address-list-${kind}`}>
      <p className="text-muted-foreground text-sm mb-2">{config.intro}</p>
      <div className="flex gap-2 mb-2">
        <Input
          type="search"
          placeholder="Search CIDR or value"
          aria-label={`Search ${config.title}`}
          value={search}
          onChange={e => setSearch(e.target.value)}
          className="h-8 text-sm"
        />
        <Button
          size="sm"
          disabled={!allowed}
          onClick={() => setEditing({})}
          className="whitespace-nowrap"
        >
          <PlusIcon aria-hidden="true" className="mr-1" />
          {inNetwork ? 'Add for this network' : 'Add'}
        </Button>
      </div>
      {!allowed && reason && <div className="text-muted-foreground text-sm mb-2">{reason}</div>}
      {actionError && (
        <Alert variant="danger" className="py-1 text-sm">
          {actionError}
        </Alert>
      )}

      {entries.length === 0 ? (
        <p className="text-muted-foreground italic text-sm mb-0">
          {inNetwork ? 'Nothing here yet, in the default or this network.' : 'Nothing here yet.'}
        </p>
      ) : shown.length === 0 ? (
        <p className="text-muted-foreground italic text-sm mb-0">No entries match “{search}”.</p>
      ) : (
        <table className="data-table data-table-sm align-middle mb-0">
          <thead>
            <tr>
              <th scope="col">CIDR</th>
              <th scope="col">{config.valueLabel}</th>
              {inNetwork && <th scope="col">From</th>}
              <th scope="col" className="text-right">
                <span className="sr-only">Actions</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {shown.map(e => (
              <tr
                key={`${e.scope}-${e.id}`}
                data-testid="address-row"
                className={e.hidden ? 'text-muted-foreground' : undefined}
              >
                <td className="font-mono">{e.hidden ? <s>{e.cidr}</s> : e.cidr}</td>
                <td>
                  {e.hidden ? (
                    <s>{valueOf(e, kind)}</s>
                  ) : (
                    valueOf(e, kind) || <span className="text-muted-foreground">—</span>
                  )}
                </td>
                {inNetwork && (
                  <td>
                    {e.scope === 'default' ? (
                      <Badge variant="secondary">default</Badge>
                    ) : e.hidden ? (
                      <Badge variant="warning">hidden here</Badge>
                    ) : e.overridesDefault ? (
                      <Badge variant="primary">overridden here</Badge>
                    ) : (
                      <Badge variant="primary">this network</Badge>
                    )}
                  </td>
                )}
                <td className="text-right whitespace-nowrap">
                  {!inNetwork ? (
                    <>
                      <Button
                        variant="link"
                        size="sm"
                        disabled={!allowed}
                        onClick={() => setEditing({ entry: e })}
                      >
                        Edit
                      </Button>
                      <Button
                        variant="link"
                        size="sm"
                        className="text-destructive"
                        disabled={!allowed}
                        onClick={() => run(() => source.remove(kind, e), "Couldn't delete it.")}
                      >
                        Delete
                      </Button>
                    </>
                  ) : e.scope === 'default' ? (
                    <>
                      <Button
                        variant="link"
                        size="sm"
                        disabled={!allowed}
                        onClick={() => setEditing({ entry: e })}
                      >
                        Override
                      </Button>
                      <Button
                        variant="link"
                        size="sm"
                        disabled={!allowed}
                        onClick={() =>
                          run(
                            () => source.put(kind, { cidr: e.cidr, hidden: true }),
                            "Couldn't hide it."
                          )
                        }
                      >
                        Hide here
                      </Button>
                    </>
                  ) : (
                    <>
                      {!e.hidden && (
                        <Button
                          variant="link"
                          size="sm"
                          disabled={!allowed}
                          onClick={() => setEditing({ entry: e })}
                        >
                          Edit
                        </Button>
                      )}
                      <Button
                        variant="link"
                        size="sm"
                        disabled={!allowed}
                        onClick={() => run(() => source.remove(kind, e), "Couldn't revert it.")}
                      >
                        {e.hidden
                          ? 'Show again'
                          : e.overridesDefault
                            ? 'Revert to default'
                            : 'Remove'}
                      </Button>
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      <EntryModal
        config={config}
        inNetwork={inNetwork}
        editing={editing}
        onHide={() => setEditing(null)}
        onSave={async input => {
          await source.put(kind, input);
          setEditing(null);
          load();
          onChanged?.();
        }}
      />
    </div>
  );
}

function EntryModal({
  config,
  inNetwork,
  editing,
  onHide,
  onSave,
}: {
  config: KindConfig;
  inNetwork: boolean;
  editing: { entry?: AddressEntry } | null;
  onHide: () => void;
  onSave: (input: AddressEntryInput) => Promise<void>;
}) {
  const { kind } = config;
  const entry = editing?.entry;
  const [cidr, setCidr] = useState('');
  const [label, setLabel] = useState('');
  const [classification, setClassification] = useState<'PRIVATE' | 'PUBLIC'>('PRIVATE');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!editing) return;
    setCidr(entry?.cidr ?? '');
    setLabel(entry?.label ?? '');
    setClassification(entry?.classification ?? 'PRIVATE');
    setError(null);
  }, [editing, entry]);

  const overriding = inNetwork && entry?.scope === 'default';
  const title = !entry
    ? inNetwork
      ? 'Add for this network'
      : 'Add to the default'
    : overriding
      ? `Override ${entry.cidr} here`
      : `Edit ${entry.cidr}`;
  const needsLabel = kind !== 'custom-private-ranges';
  const valid = cidr.trim() !== '' && (!needsLabel || label.trim() !== '' || kind === 'subnets');

  const submit = async (ev?: React.FormEvent) => {
    ev?.preventDefault();
    if (busy || !valid) return;
    setBusy(true);
    setError(null);
    try {
      await onSave(
        kind === 'custom-private-ranges'
          ? { cidr: cidr.trim(), classification }
          : { cidr: cidr.trim(), label: label.trim() || null }
      );
    } catch (e) {
      setError(apiMessage(e) ?? "Couldn't save it.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <SideDrawer
      show={!!editing}
      onHide={() => !busy && onHide()}
      title={title}
      titleId="address-entry-title"
      footer={
        <>
          <Button variant="outline" type="button" onClick={onHide} disabled={busy}>
            Cancel
          </Button>
          <Button type="submit" form="address-entry-form" disabled={busy || !valid}>
            {busy && <Spinner animation="border" size="sm" className="mr-1" />}
            Save
          </Button>
        </>
      }
    >
      <form id="address-entry-form" onSubmit={submit}>
        {overriding && (
          <p className="text-muted-foreground text-sm">
            The default says <strong>{valueOf(entry!, kind) || '—'}</strong>. What you set here
            applies in this network only; the default stays as it is everywhere else.
          </p>
        )}
        <div className="mb-4">
          <Label htmlFor="address-cidr" className="text-sm text-muted-foreground mb-1">
            CIDR or address
          </Label>
          <Input
            id="address-cidr"
            className="font-mono"
            value={cidr}
            disabled={!!entry}
            placeholder="e.g. 10.20.0.0/16"
            onChange={e => setCidr(e.target.value)}
          />
        </div>
        {kind === 'custom-private-ranges' ? (
          <div>
            <Label className="text-sm text-muted-foreground mb-1">Treat as</Label>
            <Check
              type="radio"
              id="address-internal"
              name="address-classification"
              label="Internal"
              checked={classification === 'PRIVATE'}
              onChange={() => setClassification('PRIVATE')}
            />
            <Check
              type="radio"
              id="address-external"
              name="address-classification"
              label="External"
              checked={classification === 'PUBLIC'}
              onChange={() => setClassification('PUBLIC')}
            />
          </div>
        ) : (
          <div>
            <Label htmlFor="address-label" className="text-sm text-muted-foreground mb-1">
              {config.valueLabel}
            </Label>
            <Input
              id="address-label"
              value={label}
              maxLength={100}
              onChange={e => setLabel(e.target.value)}
              placeholder={kind === 'subnets' ? 'e.g. HQ servers' : 'e.g. Branch office'}
            />
          </div>
        )}
        {error && (
          <Alert variant="danger" className="py-1 text-sm mt-4 mb-0">
            {error}
          </Alert>
        )}
      </form>
    </SideDrawer>
  );
}
