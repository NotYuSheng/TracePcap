/** The report's parts, as the backend names them (ReportRequest.Section). */
export type ReportSection =
  | 'NEEDS_A_LOOK'
  | 'HOSTS'
  | 'MAP'
  | 'STORY'
  | 'ATTACK'
  | 'TRAFFIC'
  | 'CONVERSATIONS'
  | 'EXTRACTED_FILES'
  | 'APPENDIX'
  | 'RENDERED';

export type ReportKind = 'briefing' | 'full';

export const BRIEFING: ReportSection[] = ['NEEDS_A_LOOK', 'HOSTS', 'MAP', 'STORY'];
export const FULL: ReportSection[] = [...BRIEFING, 'ATTACK', 'TRAFFIC', 'CONVERSATIONS', 'EXTRACTED_FILES', 'APPENDIX'];

export interface SectionRow {
  key: ReportSection;
  label: string;
  hint: string;
}

export const ROWS: SectionRow[] = [
  { key: 'NEEDS_A_LOOK', label: 'Needs a look', hint: 'What was flagged, with the devices named' },
  { key: 'HOSTS', label: 'Hosts by network', hint: 'Names, addresses and MACs' },
  { key: 'MAP', label: 'Network map', hint: 'Grouped as on the Network tab' },
  { key: 'STORY', label: 'Story', hint: 'The Story tab’s narrative' },
  { key: 'ATTACK', label: 'MITRE ATT&CK', hint: 'Each tactic, its techniques and where each tag came from' },
  { key: 'TRAFFIC', label: 'Traffic', hint: 'Where it goes, flows, protocols, apps' },
  { key: 'CONVERSATIONS', label: 'Conversations', hint: 'The busiest, and the internet hosts' },
  { key: 'EXTRACTED_FILES', label: 'Extracted files', hint: 'Files carved from the capture' },
  { key: 'APPENDIX', label: 'Appendix', hint: 'Every flagged conversation; how devices were classified' },
  // Never in a preset: it needs its own permission, and asking for it is audited (#1490).
  {
    key: 'RENDERED',
    label: 'Pages and emails as shown',
    hint: 'Captured web pages and emails, as text; adding it is written to the audit log',
  },
];

/** The sections a kind starts with, less the ones this capture can't have. */
export function sectionsFor(kind: ReportKind, unavailable: Set<ReportSection>): Set<ReportSection> {
  return new Set((kind === 'full' ? FULL : BRIEFING).filter(s => !unavailable.has(s)));
}

/** "As left on the Network tab: Protocol: HTTPS · Risks only" or the whole capture's line. */
export function mapCaption(asLeft: boolean, filters: string[], nodeLimitNote: string | null): string {
  if (!asLeft) return 'The whole capture, without the Network tab’s filters.';
  const parts = [filters.length ? `Filters: ${filters.join(' · ')}` : 'No filters', nodeLimitNote].filter(Boolean);
  return `As left on the Network tab. ${parts.join('. ')}${parts.length ? '.' : ''}`;
}

