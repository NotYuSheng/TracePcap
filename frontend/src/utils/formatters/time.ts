/**
 * Every time the app shows goes through here (#1403). The backend stores and sends instants (UTC);
 * which clock a person reads them on is their choice in Settings: this browser's zone (the
 * default), UTC, or a named zone such as the one a capture was taken in.
 *
 * The zone is set once from the store (`setDisplayTimeZone`, wired in `store/index.ts`), so these
 * helpers stay plain functions that any component, table cell or chart tick can call.
 */

/** The preference value that means "this browser's own zone". */
export const BROWSER_ZONE = 'browser';

let preference = BROWSER_ZONE;

/** Sets the zone from the preference: {@link BROWSER_ZONE}, "UTC", or an IANA name. */
export function setDisplayTimeZone(pref: string | null | undefined): void {
  preference = pref && isTimeZone(pref) ? pref : BROWSER_ZONE;
}

/** The preference as set ({@link BROWSER_ZONE}, "UTC" or an IANA name). */
export function displayTimeZonePreference(): string {
  return preference;
}

/** The IANA zone times are shown in. */
export function displayTimeZone(): string {
  return preference === BROWSER_ZONE ? Intl.DateTimeFormat().resolvedOptions().timeZone : preference;
}

/** Whether `zone` is one this browser can show times in. */
export function isTimeZone(zone: string): boolean {
  if (zone === BROWSER_ZONE) return true;
  try {
    new Intl.DateTimeFormat('en-GB', { timeZone: zone });
    return true;
  } catch {
    return false;
  }
}

/** Every zone this browser knows, for the Settings picker. */
export function knownTimeZones(): string[] {
  const intl = Intl as unknown as { supportedValuesOf?: (key: string) => string[] };
  const zones = intl.supportedValuesOf?.('timeZone') ?? [];
  return zones.includes('UTC') ? zones : ['UTC', ...zones];
}

/** A time from the API: an ISO string, epoch milliseconds, a Date, or an older response's array. */
export type TimeInput = string | number | number[] | Date | null | undefined;

/** Epoch milliseconds, or null when there's no time. */
export function toMs(t: TimeInput): number | null {
  if (t == null || t === '') return null;
  if (typeof t === 'number') return Number.isFinite(t) ? t : null;
  if (t instanceof Date) return Number.isNaN(t.getTime()) ? null : t.getTime();
  if (Array.isArray(t)) {
    // An older response's [y, m, d, h, mi, s, nanos], a UTC clock (#1403).
    if (t.length < 3) return null;
    const [y, mo, d, h = 0, mi = 0, s = 0, nanos = 0] = t;
    return Date.UTC(y, mo - 1, d, h, mi, s, Math.floor(nanos / 1e6));
  }
  // An ISO string without a zone is a UTC clock, as the API stores it.
  const iso = /[zZ]$|[+-]\d{2}:?\d{2}$/.test(t) || !/T\d{2}:/.test(t) ? t : `${t}Z`;
  const ms = Date.parse(iso);
  return Number.isNaN(ms) ? null : ms;
}

const cache = new Map<string, Intl.DateTimeFormat>();

function formatter(options: Intl.DateTimeFormatOptions): Intl.DateTimeFormat {
  const zone = displayTimeZone();
  const key = zone + JSON.stringify(options);
  let f = cache.get(key);
  if (!f) {
    f = new Intl.DateTimeFormat('en-GB', { timeZone: zone, hourCycle: 'h23', ...options });
    cache.set(key, f);
  }
  return f;
}

/** The zone's short name at `t` ("GMT+8", "UTC", "BST"). */
export function zoneLabel(t?: TimeInput): string {
  const ms = toMs(t ?? Date.now()) ?? Date.now();
  return formatter({ timeZoneName: 'short', hour: '2-digit' }).formatToParts(ms).find(p => p.type === 'timeZoneName')?.value ?? '';
}

export interface ClockOptions {
  /** Show seconds (default true). */
  seconds?: boolean;
  /** Show milliseconds (default false). */
  ms?: boolean;
  /** Add the zone's short name (default false: tables say it once, in their header). */
  zone?: boolean;
}

/** "17:46:33" (with `ms`: "17:46:33.959"). */
export function formatClock(t: TimeInput, opts: ClockOptions = {}): string {
  const ms = toMs(t);
  if (ms == null) return '';
  const { seconds = true, zone = false } = opts;
  let text = formatter({ hour: '2-digit', minute: '2-digit', ...(seconds ? { second: '2-digit' } : {}) }).format(ms);
  if (opts.ms) text += `.${String(((ms % 1000) + 1000) % 1000).padStart(3, '0')}`;
  return zone ? `${text} ${zoneLabel(ms)}` : text;
}

/** "7 Jul 2020" (with `year: false`: "7 Jul"). */
export function formatDate(t: TimeInput, opts: { year?: boolean } = {}): string {
  const ms = toMs(t);
  if (ms == null) return '';
  return formatter({ day: 'numeric', month: 'short', ...(opts.year === false ? {} : { year: 'numeric' }) }).format(ms);
}

/** A calendar date with no time ("2026-11-21" → "21 Nov 2026"): the same day in every zone. */
export function formatCalendarDate(isoDate: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(isoDate);
  if (!m) return isoDate;
  return new Intl.DateTimeFormat('en-GB', { timeZone: 'UTC', day: 'numeric', month: 'short', year: 'numeric' }).format(
    Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]))
  );
}

export interface DateTimeOptions extends ClockOptions {
  /** Show the year (default true). */
  year?: boolean;
}

/** "7 Jul 2020, 17:46:33 GMT+8": a time on its own, so it says its zone (unless `zone: false`). */
export function formatDateTime(t: TimeInput, opts: DateTimeOptions = {}): string {
  const ms = toMs(t);
  if (ms == null) return '';
  const { zone = true, ...clock } = opts;
  return `${formatDate(ms, { year: opts.year })}, ${formatClock(ms, { ...clock, zone })}`;
}

/** The parts of `t` on the display zone's clock. */
function wallClock(ms: number): { y: number; mo: number; d: number; h: number; mi: number; s: number } {
  const parts = formatter({ year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' }).formatToParts(ms);
  const get = (type: string) => Number(parts.find(p => p.type === type)?.value ?? 0);
  return { y: get('year'), mo: get('month'), d: get('day'), h: get('hour'), mi: get('minute'), s: get('second') };
}

const pad = (n: number, w = 2) => String(n).padStart(w, '0');

/** `t` as a datetime-local input's value, on the display zone's clock. */
export function toZonedInputValue(t: TimeInput, opts: { seconds?: boolean } = {}): string {
  const ms = toMs(t);
  if (ms == null) return '';
  const c = wallClock(ms);
  const base = `${c.y}-${pad(c.mo)}-${pad(c.d)}T${pad(c.h)}:${pad(c.mi)}`;
  return opts.seconds === false ? base : `${base}:${pad(c.s)}`;
}

/** A datetime-local value, read on the display zone's clock, as the ISO instant the API takes. */
export function fromZonedInputValue(value: string): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})(?::(\d{2}))?/.exec(value);
  if (!m) return value;
  const [y, mo, d, h, mi, s] = m.slice(1).map(v => Number(v ?? 0));
  const asUtc = Date.UTC(y, mo - 1, d, h, mi, s);
  // The zone's offset at that moment: guess, then correct once for a DST edge.
  let ms = asUtc;
  for (let i = 0; i < 2; i++) {
    const c = wallClock(ms);
    const shown = Date.UTC(c.y, c.mo - 1, c.d, c.h, c.mi, c.s);
    ms = asUtc - (shown - ms);
  }
  return new Date(ms).toISOString();
}
