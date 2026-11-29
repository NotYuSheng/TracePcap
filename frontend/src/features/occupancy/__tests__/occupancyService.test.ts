import { describe, expect, it } from 'vitest';
import { fromInputValue, toInputValue } from '../occupancyService';

describe('datetime-local values (#1403)', () => {
  it('shows a time on this browser\'s clock and sends back the same instant', () => {
    const shown = toInputValue('2020-07-07T17:46:33.959+08:00');
    expect(shown).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/);
    expect(fromInputValue(shown)).toBe('2020-07-07T09:46:33.000Z');
  });

  it('reads an older array response the same way', () => {
    const fromArray = toInputValue([2020, 7, 7, 17, 46, 33]);
    expect(new Date(fromArray).getTime()).toBe(new Date(2020, 6, 7, 17, 46, 33).getTime());
  });

  it('leaves nothing empty', () => {
    expect(toInputValue(null)).toBe('');
  });
});
