import { useEffect, useMemo, useState, type CSSProperties } from 'react';
import { Link, useParams } from 'react-router-dom';
import { Button } from '@govtechsg/sgds-react';
import { Alert } from '@components/common/Alert';
import { Spinner } from '@components/common/Spinner/Spinner';
import { InfoPopover } from '@components/common/InfoPopover';
import { EscapableOverlayTrigger } from '@components/common/EscapableOverlayTrigger';
import { storyService } from '@/features/story/services/storyService';
import { attackService } from '@/features/attack/attackService';
import type { HostAttackFlow } from '@/features/attack/types';
import type { CategoryStatus } from '@/types';
import { TacticStrip } from '@components/attack/TacticStrip';
import { tacticState, STATE_LABEL } from '@/features/attack/tacticState';
import { TacticDrawer } from '@components/attack/TacticDrawer';
import { AttackFlowTimeline } from '@components/attack/AttackFlowTimeline';
import '@components/attack/attack.css';

function AboutSources() {
  const popover = (
    <InfoPopover id="info-attack-sources" kind="How it works" title="MITRE ATT&CK tags" source="IDS rules and TracePcap's checks" docs="architecture/investigation-framework" docsAnchor="att-ck-techniques">
      <p className="mb-2">Each technique says where its tag came from:</p>
      <ul className="mb-2 ps-3">
        <li><b>Rule author</b>: the IDS rule&apos;s own ATT&amp;CK metadata.</li>
        <li><b>TracePcap check</b>: one of TracePcap&apos;s checks, claiming a technique only when its answer shows it.</li>
        <li><b>Rule class, tactic only</b>: a rule with no tag of its own, placed by its class. Never a technique.</li>
      </ul>
      <p className="mb-0">Click a tactic to see its techniques and where to look.</p>
    </InfoPopover>
  );
  return (
    <EscapableOverlayTrigger trigger="click" placement="bottom" overlay={popover}>
      <Button type="button" variant="link" className="p-0 text-muted ms-2" style={{ lineHeight: 1 }} aria-label="About ATT&CK tags">
        <i className="bi bi-info-circle" aria-hidden="true" style={{ fontSize: '0.9rem' }} />
      </Button>
    </EscapableOverlayTrigger>
  );
}

const LEGEND: { state: keyof typeof STATE_LABEL; style: CSSProperties; label: string }[] = [
  { state: 'ANSWERED', style: { background: '#166534' }, label: 'Answered' },
  { state: 'OPEN', style: { background: '#fef3c7', border: '1px solid #b45309' }, label: 'Open: evidence to look at' },
  { state: 'UNCHECKED', style: { background: '#fff', border: '1px solid #9ca3af' }, label: 'Open: no check yet' },
  { state: 'RULED_OUT', style: { background: '#e5e7eb' }, label: 'Ruled out' },
  { state: 'NOT_OBSERVABLE', style: { background: '#fff', border: '1px dashed #9ca3af' }, label: 'Not observable in a capture' },
];

/** The ATT&CK tab (#1478): every tactic on this capture, its techniques, and each host's flow. */
export function AttackPage() {
  const { fileId } = useParams<{ fileId: string }>();
  const [tactics, setTactics] = useState<CategoryStatus[] | null>(null);
  const [flows, setFlows] = useState<HostAttackFlow[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [host, setHost] = useState<string | null>(null);

  useEffect(() => {
    if (!fileId) return;
    let alive = true;
    storyService
      .getInvestigationReport(fileId)
      .then(r => { if (alive) setTactics((r.categories ?? []).filter(c => c.axis === 'ACTIVITY')); })
      .catch(() => { if (alive) setError("Couldn't load this capture's investigation."); });
    attackService
      .getAttackFlow(fileId)
      .then(f => { if (alive) setFlows(f.hosts); })
      .catch(() => { if (alive) setFlows([]); });
    return () => { alive = false; };
  }, [fileId]);

  const counts = useMemo(() => {
    const out: Partial<Record<keyof typeof STATE_LABEL, number>> = {};
    (tactics ?? []).forEach(c => {
      const s = tacticState(c);
      out[s] = (out[s] ?? 0) + 1;
    });
    return out;
  }, [tactics]);

  if (error) return <Alert variant="danger">{error}</Alert>;
  if (!tactics) {
    return (
      <div className="text-muted small py-3">
        <Spinner animation="border" size="sm" className="me-2" />
        Reading the capture…
      </div>
    );
  }
  if (tactics.length === 0) {
    return <Alert variant="info">This capture has no investigation categories yet. Re-analyse it to see ATT&amp;CK.</Alert>;
  }
  const tactic = tactics.find(c => c.key === selected) ?? null;
  const summary = (['ANSWERED', 'OPEN', 'UNCHECKED', 'RULED_OUT', 'NOT_OBSERVABLE'] as const)
    .filter(s => counts[s])
    .map(s => `${counts[s]} ${STATE_LABEL[s].toLowerCase()}`)
    .join(' · ');

  return (
    <div className="d-flex flex-column gap-4" data-testid="attack-page">
      <div>
        <h2 className="h4 mb-1 d-flex align-items-center">
          MITRE ATT&amp;CK
          <AboutSources />
        </h2>
        <p className="text-muted small mb-0">
          What this capture shows of an attack, tactic by tactic: {summary}. Every technique says where its tag came from.
        </p>
      </div>

      <section className="d-flex flex-column gap-3" aria-labelledby="attack-tactics-h">
        <h3 id="attack-tactics-h" className="h6 mb-0">Tactics</h3>
        <TacticStrip tactics={tactics} selected={selected} onSelect={setSelected} />
        <div className="attack-legend">
          {LEGEND.map(l => (
            <span key={l.state}>
              <span className="attack-legend-swatch" style={l.style} />
              {l.label}
            </span>
          ))}
        </div>
      </section>

      <section className="d-flex flex-column gap-3" aria-labelledby="attack-flow-h">
        <h3 id="attack-flow-h" className="h6 mb-0">Attack flow</h3>
        <p className="small text-muted mb-0">
          The tactics one host took part in, earliest first, from its IDS alerts and the checks that name it.
        </p>
        <AttackFlowTimeline flows={flows} host={host} onHost={setHost} tactics={tactics} />
      </section>

      <p className="small text-muted mb-0">
        The story tells what happened; this tab lists it by tactic. See the <Link to={`/analysis/${fileId}/story`}>Story</Link>.
      </p>

      <TacticDrawer
        fileId={fileId!}
        tactic={tactic}
        flows={flows}
        onHide={() => setSelected(null)}
        onShowFlow={ip => {
          setHost(ip);
          setSelected(null);
          document.getElementById('attack-flow-h')?.scrollIntoView({ behavior: 'smooth' });
        }}
      />
    </div>
  );
}

export default AttackPage;
