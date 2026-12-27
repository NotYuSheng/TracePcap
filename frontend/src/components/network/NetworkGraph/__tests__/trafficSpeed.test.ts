import { describe, expect, it } from 'vitest';
import { crossMsFor } from '../trafficParticles';

describe('crossMsFor', () => {
  it('moves dots faster for more bytes per second, on a log scale, within bounds', () => {
    expect(crossMsFor(10)).toBe(3600);
    expect(crossMsFor(1e2)).toBe(3600);
    expect(crossMsFor(1e7)).toBe(600);
    expect(crossMsFor(1e9)).toBe(600);
    const mid = crossMsFor(10 ** 4.5);
    expect(mid).toBeCloseTo(2100, 0);
    expect(crossMsFor(1e5)).toBeLessThan(crossMsFor(1e3));
  });

  it('keeps the old steady speed when the rate is unknown', () => {
    expect(crossMsFor(null)).toBe(2200);
    expect(crossMsFor(undefined)).toBe(2200);
    expect(crossMsFor(0)).toBe(2200);
  });
});
