import { afterEach, describe, expect, it } from 'vitest';
import { BROWSER_ZONE, setDisplayTimeZone } from '@/utils/formatters/time';
import { fromInputValue, toInputValue } from '../occupancyService';

afterEach(() => setDisplayTimeZone(BROWSER_ZONE));

describe('datetime-local values (#1403)', () => {
  it('shows a time on the display clock and sends back the same instant', () => {
    const shown = toInputValue('2020-07-07T17:46:33.959+08:00');
    expect(shown).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}$/);
    expect(fromInputValue(shown)).toBe('2020-07-07T09:46:33.000Z');
  });

  it('reads an older array response as a UTC clock', () => {
    setDisplayTimeZone('UTC');
    expect(toInputValue([2020, 7, 7, 9, 46, 33])).toBe('2020-07-07T09:46:33');
  });

  it('leaves nothing empty', () => {
    expect(toInputValue(null)).toBe('');
  });
});
