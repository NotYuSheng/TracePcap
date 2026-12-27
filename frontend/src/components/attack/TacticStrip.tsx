import type { CategoryStatus } from '@/types';
import { tacticState, STATE_LABEL, STATE_SWATCH, summarise } from '@/features/attack/tacticState';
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
            <span className="attack-tile-id font-mono text-[0.7rem] opacity-[0.85]">
              {c.attackId}
            </span>
            <span className="attack-tile-name text-[0.82rem] font-semibold leading-[1.25] wrap-anywhere">
              {c.label}
            </span>
            <span className="attack-tile-status text-[0.68rem] font-semibold tracking-[0.02em] uppercase">
              {STATE_LABEL[state]}
            </span>
            <span className="attack-tile-chips flex flex-wrap gap-1 mt-auto">
              {chips(c).map(x => (
                <span key={x} className="attack-chip">
                  {x}
                </span>
              ))}
            </span>
          </button>
        );
      })}
    </div>
  );
}

/** The strip as a row of squares, for the Overview card. */
export function TacticMiniStrip({ tactics }: { tactics: CategoryStatus[] }) {
  return (
    <div className="attack-mini" role="img" aria-label={`ATT&CK tactics: ${summarise(tactics)}`}>
      {tactics.map(c => (
        <span key={c.key} style={STATE_SWATCH[tacticState(c)]} />
      ))}
    </div>
  );
}
