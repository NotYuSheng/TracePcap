import type { CSSProperties } from 'react';
import type { CategoryStatus } from '@/types';
import { tacticState, STATE_LABEL } from '@/features/attack/tacticState';
import './attack.css';

/** The technique ids under a tactic, for its chips: distinct, with "+N" past two. */
function chips(c: CategoryStatus): string[] {
  const ids = [...new Set((c.techniques ?? []).map(t => t.techniqueId ?? 'tactic only'))];
  return ids.length > 2 ? [...ids.slice(0, 2), `+${ids.length - 2}`] : ids;
}

interface Props {
  /** The activity categories, in matrix order. */
  tactics: CategoryStatus[];
  selected?: string | null;
  onSelect: (key: string) => void;
}

/** The 14 ATT&CK tactics in matrix order, each coloured by its status on this capture (#1478). */
export function TacticStrip({ tactics, selected, onSelect }: Props) {
  return (
    <div className="attack-strip" data-testid="attack-strip">
      {tactics.map(c => {
        const state = tacticState(c);
        return (
          <button
            key={c.key}
            type="button"
            className={`attack-tile is-${state}${selected === c.key ? ' is-selected' : ''}`}
            aria-pressed={selected === c.key}
            aria-label={`${c.label}, ${STATE_LABEL[state]}`}
            onClick={() => onSelect(c.key)}
          >
            <span className="attack-tile-id">{c.attackId}</span>
            <span className="attack-tile-name">{c.label}</span>
            <span className="attack-tile-status">{STATE_LABEL[state]}</span>
            <span className="attack-tile-chips">
              {chips(c).map(x => (
                <span key={x} className="attack-chip">{x}</span>
              ))}
            </span>
          </button>
        );
      })}
    </div>
  );
}

const MINI_STYLE: Record<ReturnType<typeof tacticState>, CSSProperties> = {
  ANSWERED: { background: '#166534' },
  OPEN: { background: '#fef3c7', border: '1px solid #b45309' },
  UNCHECKED: { background: '#fff', border: '1px solid #9ca3af' },
  RULED_OUT: { background: '#e5e7eb' },
  NOT_OBSERVABLE: { background: '#fff', border: '1px dashed #9ca3af' },
};

/** The strip as a row of squares, for the Overview card. */
export function TacticMiniStrip({ tactics }: { tactics: CategoryStatus[] }) {
  const counts = tactics.reduce<Record<string, number>>((acc, c) => {
    const s = tacticState(c);
    acc[s] = (acc[s] ?? 0) + 1;
    return acc;
  }, {});
  const summary = Object.entries(counts).map(([s, n]) => `${n} ${STATE_LABEL[s as keyof typeof STATE_LABEL].toLowerCase()}`).join(', ');
  return (
    <div className="attack-mini" role="img" aria-label={`ATT&CK tactics: ${summary}`}>
      {tactics.map(c => (
        <span key={c.key} style={MINI_STYLE[tacticState(c)]} />
      ))}
    </div>
  );
}
