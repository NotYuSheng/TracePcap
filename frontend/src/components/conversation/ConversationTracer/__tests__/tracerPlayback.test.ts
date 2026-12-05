import { afterEach, describe, expect, it, vi } from 'vitest';
import { DEFAULT_STEP_MS, dotDurationMs, loadStepMs, saveStepMs } from '../tracerPlayback';

describe('tracer playback speed', () => {
  afterEach(() => {
    window.localStorage.clear();
    vi.restoreAllMocks();
  });

  it('defaults to 1× and remembers a chosen preset', () => {
    expect(loadStepMs()).toBe(DEFAULT_STEP_MS);
    saveStepMs(750);
    expect(loadStepMs()).toBe(750);
  });

  it('ignores a stored value that is not one of the presets', () => {
    window.localStorage.setItem('tracer-step-ms', '42');
    expect(loadStepMs()).toBe(DEFAULT_STEP_MS);
  });

  it('falls back to the default when storage throws', () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => { throw new Error('blocked'); });
    expect(loadStepMs()).toBe(DEFAULT_STEP_MS);
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => { throw new Error('blocked'); });
    expect(() => saveStepMs(500)).not.toThrow();
  });

  it('the dot always lands before the next step', () => {
    expect(dotDurationMs(3000)).toBe(500);
    expect(dotDurationMs(1500)).toBe(500);
    expect(dotDurationMs(750)).toBe(375);
    expect(dotDurationMs(500)).toBe(250);
  });
});
