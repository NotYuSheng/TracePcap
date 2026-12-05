import { formatClock, formatDate } from '@/utils/formatters/time';

/** "Today 14:05", "3 Nov 2026 09:12": when someone, or a role, last signed in, on the display clock. */
export function signInTime(at: string): string {
  const time = formatClock(at, { seconds: false });
  if (formatDate(at) === formatDate(Date.now())) return `Today ${time}`;
  return `${formatDate(at)} ${time}`;
}
