import { Link } from 'react-router-dom';
import type { CategoryStatus, TechniqueEvidence } from '@/types';
import { AttackSourceBadge } from '@components/attack/AttackSourceBadge';
import { summarise } from '@/features/attack/tacticState';
import '@components/attack/attack.css';

const isTactic = (id: string) => /^TA\d{4}$/.test(id);

/**
 * The ATT&CK ids a story part cites (#1479), each linking to the ATT&CK tab, and under them the
 * evidence behind each with where its tag came from. Ids the capture's tags don't hold aren't shown.
 */
export function PartAttack({
  ids,
  fileId,
  categories,
}: {
  ids?: string[] | null;
  fileId: string;
  categories: CategoryStatus[] | null;
}) {
  if (!ids || ids.length === 0 || !categories) return null;
  const tactics = categories.filter(c => c.axis === 'ACTIVITY');
  const all: TechniqueEvidence[] = tactics.flatMap(c => c.techniques ?? []);
  const tacticName = (id: string) => tactics.find(c => c.attackId === id)?.label;
  // Only ids the capture's tags hold now: a story written before a re-analysis can cite one it lost.
  const techniques = ids.filter(id => !isTactic(id) && all.some(e => e.techniqueId === id));
  const cited = ids.filter(isTactic);
  // A cited tactic with none of its techniques cited shows its tactic-only evidence.
  const rows = [
    ...all.filter(e => e.techniqueId && techniques.includes(e.techniqueId)),
    ...all.filter(
      e =>
        !e.techniqueId &&
        cited.includes(e.tacticId) &&
        !all.some(
          x => x.tacticId === e.tacticId && x.techniqueId && techniques.includes(x.techniqueId)
        )
    ),
  ];
  // One technique can sit under two tactics: show its evidence once.
  const seen = new Set<string>();
  const evidence = rows.filter(e => {
    const k = `${e.techniqueId ?? e.tacticId}|${e.source}|${e.basis}|${e.evidence}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  const chips = [
    ...cited.filter(id => tacticName(id)).map(id => ({ id, label: `${id} ${tacticName(id)}` })),
    ...techniques.map(id => ({
      id,
      label: `${id} ${all.find(e => e.techniqueId === id)?.techniqueName ?? ''}`.trim(),
    })),
  ];
  if (chips.length === 0) return null;
  return (
    <div className="flex flex-col gap-2 mb-2" data-testid="part-attack">
      <div className="flex flex-wrap gap-1">
        {chips.map(c => (
          <Link key={c.id} to={`/analysis/${fileId}/attack`} className="attack-chip no-underline">
            {c.label}
          </Link>
        ))}
      </div>
      {evidence.length > 0 && (
        <ul className="list-none pl-0 text-sm mb-0 flex flex-col gap-1">
          {evidence.map(e => (
            <li
              key={`${e.techniqueId ?? e.tacticId}|${e.source}|${e.basis}|${e.evidence}`}
              className="flex flex-wrap items-center gap-2"
            >
              <code>{e.techniqueId ?? e.tacticId}</code>
              <AttackSourceBadge source={e.source} basis={e.basis} />
              <span className="text-muted-foreground">{e.evidence}</span>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/** The story's one line on ATT&CK, under its headline, linking to the tab. */
export function StoryAttackLine({
  fileId,
  categories,
}: {
  fileId: string;
  categories: CategoryStatus[] | null;
}) {
  const tactics = (categories ?? []).filter(c => c.axis === 'ACTIVITY');
  if (tactics.length === 0) return null;
  return (
    <p className="text-sm mb-2" data-testid="story-attack-line">
      <b>MITRE ATT&amp;CK</b> <span className="text-muted-foreground">{summarise(tactics)}</span> ·{' '}
      <Link to={`/analysis/${fileId}/attack`}>Open the ATT&amp;CK tab</Link>
    </p>
  );
}
