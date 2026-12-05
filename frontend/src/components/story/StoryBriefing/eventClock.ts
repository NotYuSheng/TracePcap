import { formatClock, formatDateTime } from '@/utils/formatters/time';

/** An event's time on the display clock (Settings), like the rest of the app's times. */
export const eventClock = (ms: number, withDate: boolean) =>
  withDate ? formatDateTime(ms, { year: false, seconds: false, zone: false }) : formatClock(ms, { seconds: false });
