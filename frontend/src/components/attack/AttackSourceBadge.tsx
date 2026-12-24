import type { AttackTag } from '@/types';
import './attack.css';

const LABEL: Record<AttackTag['source'], string> = {
  RULE: 'Rule author',
  CHECK: 'TracePcap check',
  RULE_CLASS: 'Rule class, tactic only',
  ANALYST: 'Added by an analyst',
  DETECTION_RULE: 'Detection rule',
};

/** Where an ATT&CK tag came from (#1477): the rule's own metadata, a check, or the rule's class. */
export function AttackSourceBadge({
  source,
  basis,
}: {
  source: AttackTag['source'];
  basis?: string | null;
}) {
  const label =
    source === 'CHECK' && basis
      ? `TracePcap check: ${basis.split(':')[0]}`
      : source === 'ANALYST' && basis
        ? `Added by ${basis}`
        : source === 'DETECTION_RULE' && basis
          ? `Detection rule: ${basis}`
          : LABEL[source];
  return <span className={`attack-source src-${source}`}>{label}</span>;
}

/** An alert's ATT&CK tags, compact: tactic, technique when known, and where it came from. */
export function AttackTags({ tags }: { tags?: AttackTag[] | null }) {
  if (!tags || tags.length === 0) return null;
  return (
    <span className="inline-flex flex-wrap gap-1 items-center" data-testid="attack-tags">
      {tags.map((t, i) => (
        <span key={i} className="inline-flex gap-1 items-center">
          <span className="attack-chip">
            {t.techniqueId
              ? `${t.techniqueId} ${t.techniqueName ?? ''}`.trim()
              : `${t.tacticId} ${t.tacticName}`}
          </span>
          <AttackSourceBadge source={t.source} basis={t.basis} />
        </span>
      ))}
    </span>
  );
}
