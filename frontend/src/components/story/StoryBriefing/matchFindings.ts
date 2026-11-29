import type { Finding, NarrativeSection } from '@/types';

/** What a part says when it is about a finding of this type. */
const TYPE_TERMS: Record<Finding['type'], string[]> = {
  LONG_SESSION: ['long session', 'long-lived', 'long lived', 'keep-alive', 'keep alive', 'persistent session'],
  PORT_PROTOCOL_MISMATCH: ['port mismatch', 'non-standard port', 'nonstandard port', 'unusual port'],
  VOLUME: ['top talker', 'scale', 'of the traffic', 'of traffic', 'volume'],
  BEACON: ['beacon', 'periodic', 'regular interval'],
  TLS_ANOMALY: ['tls', 'certificate', 'self-signed'],
  FAN_OUT: ['fan-out', 'fan out', 'scan', 'many hosts'],
  UNKNOWN_APP: ['unknown app', 'unidentified', 'unknown traffic'],
  COVERAGE_GAP: ['coverage', 'not covered'],
  NDPI_RISK: ['ndpi', 'risk flag'],
  DETECTION_RULE: ['detection rule', 'rule'],
};

const lower = (s: string | null | undefined) => (s ?? '').toLowerCase();

/** The finding's own words a part would repeat: an nDPI risk's name, a port, a rule's name. */
function ownTerms(f: Finding): string[] {
  const title = lower(f.title);
  const terms: string[] = [];
  const named = /^(?:ndpi risk|detection rule|rule):\s*(.+)$/.exec(title);
  if (named) terms.push(named[1].trim());
  for (const port of title.match(/\bport (\d{2,5})\b/g) ?? []) terms.push(port.slice(5));
  return terms.filter(t => t.length >= 3);
}

/**
 * Which part of the story each finding belongs under: the one that talks about it most (its type's
 * words, its own name or port; the part's title counts triple), among the parts naming one of its
 * hosts. The summary isn't a candidate (it leads, and would claim everything), and a finding no
 * part talks about stays only in the full list. Each finding goes to one part, so none repeats.
 */
export function matchFindings(sections: NarrativeSection[], findings: Finding[]): Map<NarrativeSection, Finding[]> {
  const out = new Map<NarrativeSection, Finding[]>();
  const candidates = sections
    .filter(s => s.type !== 'summary')
    .map(s => ({
      section: s,
      title: lower(s.title),
      text: `${lower(s.lede)} ${lower(s.content)} ${(s.keyFacts ?? []).map(lower).join(' ')}`,
      hosts: new Set(s.relatedData?.hosts ?? []),
    }));

  for (const f of findings) {
    const terms = [...TYPE_TERMS[f.type] ?? [], ...ownTerms(f)];
    let best: (typeof candidates)[number] | null = null;
    let bestScore = 0;
    for (const c of candidates) {
      // A part that names hosts, and none of this finding's, is about something else.
      if (c.hosts.size > 0 && f.affectedIps.length > 0 && !f.affectedIps.some(ip => c.hosts.has(ip))) continue;
      let score = 0;
      for (const t of terms) {
        if (c.title.includes(t)) score += 3;
        if (c.text.includes(t)) score += 1;
      }
      if (score > bestScore) {
        best = c;
        bestScore = score;
      }
    }
    if (best) out.set(best.section, [...(out.get(best.section) ?? []), f]);
  }
  return out;
}

const RANK: Record<Finding['severity'], number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 };

/** Most severe first, keeping the detectors' order within a severity. */
export const bySeverity = (a: Finding, b: Finding) => RANK[a.severity] - RANK[b.severity];
