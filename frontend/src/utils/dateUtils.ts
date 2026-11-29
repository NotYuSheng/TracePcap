import { toMs } from './formatters/time';

/** A time from the API (ISO string, or an older response's array) as epoch milliseconds; 0 if none. */
export const parseDateTime = (dt: string | number[]): number => toMs(dt) ?? 0;
