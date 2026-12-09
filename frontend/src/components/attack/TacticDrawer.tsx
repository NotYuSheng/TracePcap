import { Link } from 'react-router-dom';
import { SideDrawer } from '@components/common/SideDrawer';
import type { CategoryStatus } from '@/types';
import type { HostAttackFlow } from '@/features/attack/types';
import { AttackSourceBadge } from './AttackSourceBadge';
import { DisagreeButton, TacticCalls } from './TacticCalls';
import { STATE_LABEL, tacticState } from '@/features/attack/tacticState';
import './attack.css';

interface Props {
  fileId: string;
  tactic: CategoryStatus | null;
  /** Each host's flow, for which hosts took part in this tactic. */
  flows: HostAttackFlow[];
  onHide: () => void;
  onShowFlow: (ip: string) => void;
  /** After an analyst adds or dismisses a tag: reload the capture's tactics. */
  onChanged: () => void;
}

/** One tactic on this capture: its techniques and where each tag came from, and where to look. */
export function TacticDrawer({ fileId, tactic, flows, onHide, onShowFlow, onChanged }: Props) {
  const techniques = tactic?.techniques ?? [];
  const hosts = tactic ? flows.filter(h => h.tactics.includes(tactic.attackId ?? '')) : [];
  const state = tactic ? tacticState(tactic) : 'UNCHECKED';
  // Alert tags, which the Conversations ATT&CK filter reads; a check's tag has no alerts to filter by.
  const alertTagged = techniques.some(t => t.source === 'RULE' || t.source === 'RULE_CLASS');
  return (
    <SideDrawer
      show={tactic != null}
      onHide={onHide}
      titleId="attack-tactic-title"
      title={
        tactic ? (
          <span>
            {tactic.label} <span className="text-muted fw-normal small">{tactic.attackId}</span>
          </span>
        ) : ''
      }
    >
      {tactic && (
        <div className="d-flex flex-column gap-4" data-testid="attack-tactic-drawer">
          <div>
            <span className={`attack-status is-${state}`}>{STATE_LABEL[state]}</span>
            {tactic.reason && <p className="small text-muted mt-2 mb-0">{tactic.reason}</p>}
          </div>

          <section>
            <h3 className="h6 mb-2">Techniques seen</h3>
            {techniques.length === 0 ? (
              <p className="small text-muted mb-0">No technique is tagged for this tactic on this capture.</p>
            ) : (
              <ul className="list-unstyled d-flex flex-column gap-2 mb-0">
                {techniques.map((t, i) => (
                  <li key={i} className="border rounded p-2">
                    <div className="d-flex flex-wrap align-items-baseline gap-2">
                      <code className="small">{t.techniqueId ?? t.tacticId}</code>
                      <span className="fw-semibold small">{t.techniqueName ?? 'Tactic only, no technique claimed'}</span>
                    </div>
                    <div className="d-flex flex-wrap align-items-center gap-2 mt-1">
                      <AttackSourceBadge source={t.source} basis={t.basis} />
                      <span className="small text-muted">{t.evidence}</span>
                    </div>
                    {t.source !== 'ANALYST' && <DisagreeButton fileId={fileId} technique={t} onChanged={onChanged} />}
                  </li>
                ))}
              </ul>
            )}
          </section>

          {(tactic.leads.length > 0 || alertTagged) && (
            <section>
              <h3 className="h6 mb-2">Where to look</h3>
              <ul className="list-unstyled d-flex flex-column gap-1 mb-0 small">
                {alertTagged && (
                  <li>
                    <Link to={`/analysis/${fileId}/conversations?attack=${encodeURIComponent(tactic.attackId ?? '')}`}>
                      Show its conversations
                    </Link>
                    <span className="text-muted"> · every conversation whose IDS alerts carry {tactic.attackId}</span>
                  </li>
                )}
                {tactic.leads.map((l, i) => (
                  <li key={i}>
                    <Link to={`/analysis/${fileId}/conversations?${l.query}`}>{l.label}</Link>
                    {l.shows && <span className="text-muted"> · {l.shows}</span>}
                  </li>
                ))}
              </ul>
            </section>
          )}

          <TacticCalls fileId={fileId} tactic={tactic} onChanged={onChanged} />

          {hosts.length > 0 && (
            <section>
              <h3 className="h6 mb-2">Hosts</h3>
              <ul className="list-unstyled d-flex flex-column gap-1 mb-0 small">
                {hosts.map(h => (
                  <li key={h.ip} className="d-flex flex-wrap gap-2 align-items-baseline">
                    <code>{h.ip}</code>
                    <button type="button" className="btn btn-link btn-sm p-0" onClick={() => onShowFlow(h.ip)}>
                      Show its attack flow
                    </button>
                  </li>
                ))}
              </ul>
            </section>
          )}
        </div>
      )}
    </SideDrawer>
  );
}
