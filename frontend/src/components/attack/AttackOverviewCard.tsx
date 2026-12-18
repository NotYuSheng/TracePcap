import { Link } from 'react-router-dom';
import type { CategoryStatus } from '@/types';
import { TacticMiniStrip } from './TacticStrip';
import { summarise } from '@/features/attack/tacticState';
import './attack.css';

/** The Overview's ATT&CK card (#1478): the 14 tactics as squares, the answered techniques, a link. */
export function AttackOverviewCard({ fileId, categories }: { fileId: string; categories: CategoryStatus[] | null }) {
  const tactics = (categories ?? []).filter(c => c.axis === 'ACTIVITY');
  if (tactics.length === 0) return null;
  const summary = summarise(tactics);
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
