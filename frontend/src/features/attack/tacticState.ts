import type { CSSProperties } from 'react';
import type { CategoryStatus } from '@/types';

/** A tactic's look: open with nothing to look at reads as "no check yet", like Story's grid. */
export function tacticState(
  c: CategoryStatus
): 'ANSWERED' | 'OPEN' | 'UNCHECKED' | 'RULED_OUT' | 'NOT_OBSERVABLE' {
  if (
    c.status === 'OPEN' &&
    c.unchecked &&
    (c.techniques?.length ?? 0) === 0 &&
    c.leads.length === 0
  ) {
    return 'UNCHECKED';
  }
  return c.status;
}

export const STATE_LABEL: Record<ReturnType<typeof tacticState>, string> = {
  ANSWERED: 'Answered',
  OPEN: 'Open',
  UNCHECKED: 'No check yet',
  RULED_OUT: 'Ruled out',
  NOT_OBSERVABLE: 'Not observable',
};

export type TacticState = ReturnType<typeof tacticState>;

/** The states in the order they're counted and shown. */
export const STATE_ORDER: TacticState[] = [
  'ANSWERED',
  'OPEN',
  'UNCHECKED',
  'RULED_OUT',
  'NOT_OBSERVABLE',
];

/**
 * Each state's swatch, for the legend and the Overview's squares. The tiles' own colours are the
 * same values in attack.css; change both together.
 */
export const STATE_SWATCH: Record<TacticState, CSSProperties> = {
  // The colours live in attack.css (--attack-*), so the dark theme can change them.
  ANSWERED: { background: 'var(--attack-answered)' },
  OPEN: { background: 'var(--attack-open-bg)', border: '1px solid var(--attack-open-border)' },
  UNCHECKED: {
    background: 'var(--attack-plain-bg)',
    border: '1px solid var(--attack-plain-border)',
  },
  RULED_OUT: { background: 'var(--attack-ruled)' },
  NOT_OBSERVABLE: {
    background: 'var(--attack-plain-bg)',
    border: '1px dashed var(--attack-plain-border)',
  },
};

/** "2 answered · 3 open · 4 no check yet": how many tactics are in each state. */
export function summarise(tactics: CategoryStatus[]): string {
  const counts: Partial<Record<TacticState, number>> = {};
  tactics.forEach(c => {
    const s = tacticState(c);
    counts[s] = (counts[s] ?? 0) + 1;
  });
  return STATE_ORDER.filter(s => counts[s])
    .map(s => `${counts[s]} ${STATE_LABEL[s].toLowerCase()}`)
    .join(' · ');
}
