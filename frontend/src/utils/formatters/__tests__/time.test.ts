import { afterEach, describe, expect, it } from 'vitest';
import {
  BROWSER_ZONE,
  displayTimeZone,
  formatCalendarDate,
  formatClock,
  formatDate,
  formatDateTime,
  fromZonedInputValue,
  setDisplayTimeZone,
  toMs,
  toZonedInputValue,
  zoneLabel,
} from '../time';

// hp-sub.pcap's first packet: 2020-07-07 09:46:33.959 UTC
const T = Date.UTC(2020, 6, 7, 9, 46, 33, 959);

afterEach(() => setDisplayTimeZone(BROWSER_ZONE));

describe('times on the display clock (#1403)', () => {
  it('reads every shape the API sends as the same instant', () => {
    expect(toMs('2020-07-07T09:46:33.959Z')).toBe(T);
    expect(toMs('2020-07-07T17:46:33.959+08:00')).toBe(T);
    expect(toMs('2020-07-07T09:46:33.959')).toBe(T); // no zone: a UTC clock, as stored
    expect(toMs([2020, 7, 7, 9, 46, 33, 959_000_000])).toBe(T);
    expect(toMs(T)).toBe(T);
    expect(toMs(null)).toBeNull();
    expect(toMs('not a time')).toBeNull();
  });

  it('shows UTC when chosen', () => {
    setDisplayTimeZone('UTC');
    expect(formatClock(T)).toBe('09:46:33');
    expect(formatClock(T, { ms: true })).toBe('09:46:33.959');
    expect(formatDate(T)).toBe('7 Jul 2020');
    expect(formatDateTime(T)).toBe('7 Jul 2020, 09:46:33 UTC');
    expect(zoneLabel(T)).toBe('UTC');
  });

  it('shows a named zone, across midnight', () => {
    setDisplayTimeZone('Asia/Singapore');
    expect(formatDateTime(T, { seconds: false })).toBe('7 Jul 2020, 17:46 GMT+8');
    setDisplayTimeZone('America/Los_Angeles');
    expect(formatDate(Date.UTC(2020, 6, 7, 3, 0))).toBe('6 Jul 2020');
  });

  it('falls back to the browser for an unknown zone', () => {
    setDisplayTimeZone('Not/AZone');
    expect(displayTimeZone()).toBe(Intl.DateTimeFormat().resolvedOptions().timeZone);
  });

  it('round-trips a datetime-local value on the display clock', () => {
    setDisplayTimeZone('Asia/Singapore');
    expect(toZonedInputValue(T)).toBe('2020-07-07T17:46:33');
    expect(fromZonedInputValue('2020-07-07T17:46:33')).toBe('2020-07-07T09:46:33.000Z');
    setDisplayTimeZone('Europe/London'); // BST in July
    expect(fromZonedInputValue('2020-07-07T10:46')).toBe('2020-07-07T09:46:00.000Z');
  });

  it('keeps a calendar date the same day everywhere', () => {
    setDisplayTimeZone('Pacific/Honolulu');
    expect(formatCalendarDate('2026-11-21')).toBe('21 Nov 2026');
  });
});
