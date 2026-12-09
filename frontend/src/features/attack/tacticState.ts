import type { CategoryStatus } from '@/types';

/** A tactic's look: open with nothing to look at reads as "no check yet", like Story's grid. */
export function tacticState(c: CategoryStatus): 'ANSWERED' | 'OPEN' | 'UNCHECKED' | 'RULED_OUT' | 'NOT_OBSERVABLE' {
  if (c.status === 'OPEN' && c.unchecked && (c.techniques?.length ?? 0) === 0 && c.leads.length === 0) {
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
