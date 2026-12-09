import { Link } from 'react-router-dom';
import type { CategoryStatus } from '@/types';
import { TacticMiniStrip } from './TacticStrip';
import { tacticState, STATE_LABEL } from '@/features/attack/tacticState';
import './attack.css';

/** The Overview's ATT&CK card (#1478): the 14 tactics as squares, the answered techniques, a link. */
export function AttackOverviewCard({ fileId, categories }: { fileId: string; categories: CategoryStatus[] | null }) {
  const tactics = (categories ?? []).filter(c => c.axis === 'ACTIVITY');
  if (tactics.length === 0) return null;
  const counts: Partial<Record<keyof typeof STATE_LABEL, number>> = {};
  tactics.forEach(c => {
    const s = tacticState(c);
    counts[s] = (counts[s] ?? 0) + 1;
  });
  const summary = (['ANSWERED', 'OPEN', 'UNCHECKED', 'RULED_OUT', 'NOT_OBSERVABLE'] as const)
    .filter(s => counts[s])
    .map(s => `${counts[s]} ${STATE_LABEL[s].toLowerCase()}`)
    .join(' · ');
  const answered = tactics.filter(c => c.status === 'ANSWERED');
  return (
    <section className="ov-card" aria-labelledby="ov-attack" data-testid="attack-overview-card">
      <div className="ov-head">
        <h2 id="ov-attack">MITRE ATT&amp;CK</h2>
        <Link to={`/analysis/${fileId}/attack`} className="small ms-auto">Open the ATT&amp;CK tab</Link>
      </div>
      <p className="small text-muted mb-2">{summary}</p>
      <TacticMiniStrip tactics={tactics} />
      {answered.length > 0 && (
        <ul className="list-unstyled small mt-2 mb-0 d-flex flex-column gap-1">
          {answered.map(c => {
            const ids = [...new Set((c.techniques ?? []).map(t => t.techniqueId).filter(Boolean))];
            return (
              <li key={c.key}>
                <b>{c.label}</b>
                {ids.length > 0 && <span className="text-muted"> · <code>{ids.join(' · ')}</code></span>}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
