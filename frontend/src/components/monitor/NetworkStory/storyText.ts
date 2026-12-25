import type { InsightAudience, InsightFocus } from '@/features/insights/types/insights.types';

/** "snapshot 3" or "snapshots 2 to 5", numbered from 1. */
export function rangeLabel(from: number, to: number): string {
  return from === to ? `snapshot ${from}` : `snapshots ${from} to ${to}`;
}

export const AUDIENCE_OPTIONS: { value: InsightAudience; label: string; desc: string }[] = [
  {
    value: 'TECHNICAL',
    label: 'Technical',
    desc: 'IPs, MACs, protocol names verbatim, for active investigators',
  },
  { value: 'EXECUTIVE', label: 'Executive', desc: 'Plain English and business impact, no jargon' },
  { value: 'OT', label: 'OT / ICS', desc: 'Framed around operational and industrial impact' },
];

export const FOCUS_OPTIONS: { value: InsightFocus; label: string; desc: string }[] = [
  {
    value: 'SECURITY',
    label: 'Security',
    desc: 'Suspicious patterns, ARP spoofing, lateral movement leads',
  },
  {
    value: 'OPERATIONAL',
    label: 'Operational',
    desc: 'Expected vs unexpected, from a network ops view',
  },
  {
    value: 'COMPLIANCE',
    label: 'Compliance',
    desc: 'Baseline deviations, reviewed vs unreviewed changes',
  },
];

export const labelOf = (opts: { value: string; label: string }[], v?: string | null) =>
  opts.find(o => o.value === v)?.label ?? v ?? '';
