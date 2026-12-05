import { parseDateTime } from '../dateUtils';

describe('parseDateTime', () => {
  it('parses an ISO date string in UTC', () => {
    expect(parseDateTime('2025-06-15T10:30:00Z')).toBe(1749983400000);
  });

  it('parses an older response\'s array [Y, M, D, h, m, s] as a UTC clock (#1403)', () => {
    expect(parseDateTime([2025, 6, 15, 10, 30, 0])).toBe(Date.UTC(2025, 5, 15, 10, 30, 0));
  });

  it('parses a 5-element array (seconds omitted)', () => {
    expect(parseDateTime([2025, 6, 15, 10, 30])).toBe(Date.UTC(2025, 5, 15, 10, 30));
  });

  it('returns 0 for a short array', () => {
    expect(parseDateTime([2025, 6])).toBe(0);
  });

  it('returns 0 for an invalid date string', () => {
    expect(parseDateTime('invalid-date')).toBe(0);
  });
});
