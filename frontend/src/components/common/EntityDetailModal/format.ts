// formatBytes is the shared formatter now (#733); this module keeps the local import
// path its sections already use.
export { formatBytes, formatNumber } from '@/utils/formatters';

import { formatDate } from '@/utils/formatters/time';
import type { CSSProperties } from 'react';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';

export function formatSnapTime(snap: NetworkSnapshot): string {
  if (!snap.startTime) return snap.fileName;
  return formatDate(snap.startTime);
}

export function stringHue(s: string): number {
  let h = 0;
  for (let i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) & 0xffffffff;
  return Math.abs(h) % 360;
}

export function hashBadgeStyle(s: string): CSSProperties {
  const hue = stringHue(s);
  return {
    '--badge-hue': hue,
    background: `hsl(${hue}, 40%, 88%)`,
    color: `hsl(${hue}, 50%, 28%)`,
    border: `1px solid hsl(${hue}, 35%, 72%)`,
  } as CSSProperties;
}
