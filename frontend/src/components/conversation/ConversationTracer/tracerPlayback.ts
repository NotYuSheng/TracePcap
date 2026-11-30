/**
 * Auto-play speed in the Conversation Tracer (#300): how long each step stays before the next.
 * 1× is the original 1500 ms. The choice is remembered per browser; storage that throws (private
 * windows, blocked site data) just means the default.
 */
export const PLAYBACK_SPEEDS = [
  { label: '0.5×', ms: 3000 },
  { label: '1×', ms: 1500 },
  { label: '2×', ms: 750 },
  { label: '3×', ms: 500 },
] as const;

export const DEFAULT_STEP_MS = 1500;
const STORAGE_KEY = 'tracer-step-ms';

export function loadStepMs(): number {
  try {
    const v = Number(window.localStorage.getItem(STORAGE_KEY));
    return PLAYBACK_SPEEDS.some(s => s.ms === v) ? v : DEFAULT_STEP_MS;
  } catch {
    return DEFAULT_STEP_MS;
  }
}

export function saveStepMs(ms: number): void {
  try {
    window.localStorage.setItem(STORAGE_KEY, String(ms));
  } catch {
    // not remembered; the speed still applies for this session
  }
}

/**
 * How long the dot takes to cross the edge: half a step, at most 500 ms, so at any speed it lands
 * with time to spare and, while playing, runs again until the step advances.
 */
export function dotDurationMs(stepMs: number): number {
  return Math.min(500, Math.round(stepMs / 2));
}
