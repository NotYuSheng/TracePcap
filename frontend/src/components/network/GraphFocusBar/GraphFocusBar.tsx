import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { NativeSelect } from '@/components/ui/native-select';
import type { GraphNode } from '@/features/network/types';
import type { GraphFocus } from '@/features/network/services/neighbourhood';
import { plural } from '@/utils/formatters';
import { TargetIcon } from 'lucide-react';

interface Props {
  focus: GraphFocus;
  onChange: (focus: GraphFocus | null) => void;
  /** Every node the graph loaded, to name the focus and pick a route's other end. */
  nodes: GraphNode[];
  /** How many hosts the focus shows. */
  shown: number;
  /** Nothing in the capture connects a route's two ends. */
  empty: boolean;
  /** A route's length. */
  routeHops?: number;
}

const nameOf = (nodes: GraphNode[], id: string) => {
  const n = nodes.find(x => x.id === id);
  return n ? (n.data.hostname ? `${n.data.hostname} (${n.data.ip})` : (n.label ?? n.data.ip)) : id;
};

/**
 * What the graph is focused on (#647), with its depth or its route's other end. It shows what this
 * capture saw: a host's other contacts may be outside the capture, so it never says "all".
 */
export function GraphFocusBar({ focus, onChange, nodes, shown, empty, routeHops }: Props) {
  const [to, setTo] = useState('');
  const pick = (value: string) => {
    const match = nodes.find(
      n => n.id === value || n.data.ip === value || n.label === value || n.data.hostname === value
    );
    return match?.id ?? null;
  };

  return (
    <div
      className="graph-focus-bar border rounded p-2 mb-2 text-sm flex flex-wrap items-center gap-2"
      data-testid="graph-focus-bar"
    >
      <TargetIcon aria-hidden="true" />
      {focus.kind === 'hops' ? (
        <>
          <span>
            Showing <strong>{focus.ids.map(id => nameOf(nodes, id)).join(', ')}</strong> and the
            hosts within
          </span>
          <NativeSelect
            size="sm"
            aria-label="Hops"
            style={{ width: 'auto' }}
            value={focus.depth}
            onChange={e => onChange({ ...focus, depth: Number(e.target.value) })}
          >
            {[1, 2, 3].map(d => (
              <option key={d} value={d}>
                {plural(d, 'hop')}
              </option>
            ))}
          </NativeSelect>
          <span className="text-muted-foreground">({plural(shown, 'host')})</span>
          {focus.ids.length === 1 && (
            <form
              className="flex gap-1 items-center md:ml-2"
              onSubmit={e => {
                e.preventDefault();
                const id = pick(to.trim());
                if (id && id !== focus.ids[0]) {
                  onChange({ kind: 'path', from: focus.ids[0], to: id });
                  setTo('');
                }
              }}
            >
              <Input
                list="graph-focus-hosts"
                aria-label="Route to another host"
                placeholder="Route to… (address or name)"
                value={to}
                onChange={e => setTo(e.target.value)}
                style={{ width: 220 }}
                className="h-8 text-sm"
              />
              <datalist id="graph-focus-hosts">
                {nodes.slice(0, 500).map(n => (
                  <option key={n.id} value={n.data.ip}>
                    {n.data.hostname ?? ''}
                  </option>
                ))}
              </datalist>
              <Button variant="outline" size="sm" type="submit" disabled={!pick(to.trim())}>
                Show route
              </Button>
            </form>
          )}
        </>
      ) : (
        <span>
          {empty ? (
            <>
              Nothing in this capture connects <strong>{nameOf(nodes, focus.from)}</strong> and{' '}
              <strong>{nameOf(nodes, focus.to)}</strong>, with the filters as they are.
            </>
          ) : (
            <>
              The shortest routes from <strong>{nameOf(nodes, focus.from)}</strong> to{' '}
              <strong>{nameOf(nodes, focus.to)}</strong>
              {routeHops != null ? `: ${plural(routeHops, 'hop')}` : ''} ({plural(shown, 'host')} on
              them)
            </>
          )}
        </span>
      )}
      <span className="text-muted-foreground">
        · as seen in this capture: other contacts may fall outside it
      </span>
      <Button variant="outline" size="sm" className="ml-auto" onClick={() => onChange(null)}>
        Show everything
      </Button>
    </div>
  );
}
