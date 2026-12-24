// formatBytes is the shared formatter now (#733); this module keeps the local import
// path its sections already use.
export { formatBytes, formatNumber } from '@/utils/formatters';

import { formatDate } from '@/utils/formatters/time';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';

export function formatSnapTime(snap: NetworkSnapshot): string {
  if (!snap.startTime) return snap.fileName;
  return formatDate(snap.startTime);
}
