import { useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { Alert } from '@components/common/Alert';
import { Spinner } from '@components/common/Spinner/Spinner';
import { InfoPopover } from '@components/common/InfoPopover';
import { EscapableOverlayTrigger } from '@components/common/EscapableOverlayTrigger';
import { storyService } from '@/features/story/services/storyService';
import { downloadNavigatorLayer } from '@/features/attack/attackExport';
import type { HostAttackFlow } from '@/features/attack/types';
import type { CategoryStatus } from '@/types';
import { TacticStrip } from '@components/attack/TacticStrip';
import { STATE_ORDER, STATE_SWATCH, summarise } from '@/features/attack/tacticState';
import { TacticDrawer } from '@components/attack/TacticDrawer';
import { AttackFlowTimeline } from '@components/attack/AttackFlowTimeline';
import '@components/attack/attack.css';
import { DownloadIcon, InfoIcon } from 'lucide-react';

function AboutSources() {
  const popover = (
    <InfoPopover
      id="info-attack-sources"
      kind="How it works"
      title="MITRE ATT&CK tags"
      source="IDS rules and TracePcap's checks"
      docs="architecture/investigation-framework"
      docsAnchor="att-ck-techniques"
    >
      <p className="mb-2">Each technique says where its tag came from:</p>
      <ul className="mb-2 pl-4">
        <li>
          <b>Rule author</b>: the IDS rule&apos;s own ATT&amp;CK metadata.
        </li>
        <li>
          <b>TracePcap check</b>: one of TracePcap&apos;s checks, claiming a technique only when its
          answer shows it.
        </li>
        <li>
          <b>Rule class, tactic only</b>: a rule with no tag of its own, placed by its class. Never
          a technique.
        </li>
      </ul>
      <p className="mb-0">Click a tactic to see its techniques and where to look.</p>
    </InfoPopover>
  );
  return (
    <EscapableOverlayTrigger trigger="click" placement="bottom" overlay={popover}>
      <Button
        variant="link"
        type="button"
        className="p-0 text-muted-foreground ml-2"
        style={{ lineHeight: 1 }}
        aria-label="About ATT&CK tags"
      >
        <InfoIcon aria-hidden="true" style={{ fontSize: '0.9rem' }} />
      </Button>
    </EscapableOverlayTrigger>
  );
}

const LEGEND_LABEL: Record<(typeof STATE_ORDER)[number], string> = {
  ANSWERED: 'Answered',
  OPEN: 'Open: evidence to look at',
  UNCHECKED: 'Open: no check yet',
  RULED_OUT: 'Ruled out',
  NOT_OBSERVABLE: 'Not observable in a capture',
};

/**
 * The ATT&CK tab (#1478): every tactic on this capture, its techniques, and each host's flow. Keyed
 * by the capture, so moving to another one starts fresh: nothing of the last one shows while it loads.
 */
export function AttackPage() {
  const { fileId } = useParams<{ fileId: string }>();
  return <AttackView key={fileId} fileId={fileId} />;
}

function AttackView({ fileId }: { fileId?: string }) {
  const [tactics, setTactics] = useState<CategoryStatus[] | null>(null);
  /** Null when the backend sent none (an older one): then the flow says it couldn't be read. */
  const [flows, setFlows] = useState<HostAttackFlow[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const [host, setHost] = useState<string | null>(null);
  /** Bumped after an analyst's call, to re-read the tactics. */
  const [version, setVersion] = useState(0);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);

  const exportLayer = async () => {
    if (!fileId) return;
    setExporting(true);
    setExportError(null);
    try {
      await downloadNavigatorLayer(fileId);
    } catch {
      setExportError("Couldn't make the Navigator layer.");
    } finally {
      setExporting(false);
    }
  };

  useEffect(() => {
    if (!fileId) return;
    let alive = true;
    storyService
      .getInvestigationReport(fileId)
      .then(r => {
        if (!alive) return;
        setTactics((r.categories ?? []).filter(c => c.axis === 'ACTIVITY'));
        setFlows(r.attackFlow ? r.attackFlow.hosts : null);
      })
      .catch(() => {
        if (alive) setError("Couldn't load this capture's investigation.");
      });
    return () => {
      alive = false;
    };
  }, [fileId, version]);

  if (error) return <Alert variant="danger">{error}</Alert>;
  if (!tactics) {
    return (
      <div className="text-muted-foreground text-sm py-4">
        <Spinner animation="border" size="sm" className="mr-2" />
        Reading the capture…
      </div>
    );
  }
  if (tactics.length === 0) {
    return (
      <Alert variant="info">
        This capture has no investigation categories yet. Re-analyse it to see ATT&amp;CK.
      </Alert>
    );
  }
  const tactic = tactics.find(c => c.key === selected) ?? null;
  const summary = summarise(tactics);

  return (
    <div className="flex flex-col gap-6" data-testid="attack-page">
      <div>
        <div className="flex flex-wrap items-center gap-2 mb-1">
          <h2 className="h4 mb-0 flex items-center">
            MITRE ATT&amp;CK
            <AboutSources />
          </h2>
          <Button
            variant="outline"
            type="button"
            size="sm"
            className="ml-auto"
            disabled={exporting}
            onClick={exportLayer}
          >
            <DownloadIcon aria-hidden="true" className="mr-1" />
            Navigator layer
          </Button>
        </div>
        {exportError && <p className="text-sm text-destructive mb-1">{exportError}</p>}
        <p className="text-muted-foreground text-sm mb-0">
          What this capture shows of an attack, tactic by tactic: {summary}. Every technique says
          where its tag came from.
        </p>
      </div>

      <section className="flex flex-col gap-4" aria-labelledby="attack-tactics-h">
        <h3 id="attack-tactics-h" className="h6 mb-0">
          Tactics
        </h3>
        <TacticStrip tactics={tactics} selected={selected} onSelect={setSelected} />
        <div className="attack-legend flex flex-wrap gap-3.5 text-[0.75rem] text-[#525a68] dark:text-(--muted-foreground)">
          {STATE_ORDER.map(s => (
            <span key={s}>
              <span
                className="attack-legend-swatch inline-block w-[13px] h-[13px] rounded-[3px] mr-1.5 [vertical-align:-2px]"
                style={STATE_SWATCH[s]}
              />
              {LEGEND_LABEL[s]}
            </span>
          ))}
        </div>
      </section>

      <section className="flex flex-col gap-4" aria-labelledby="attack-flow-h">
        <h3 id="attack-flow-h" className="h6 mb-0">
          Attack flow
        </h3>
        <p className="text-sm text-muted-foreground mb-0">
          The tactics one host took part in, earliest first, from its IDS alerts and the checks that
          name it.
        </p>
        {flows ? (
          <AttackFlowTimeline flows={flows} host={host} onHost={setHost} tactics={tactics} />
        ) : (
          <p className="text-sm text-muted-foreground mb-0" data-testid="attack-flow-missing">
            Couldn&apos;t read the attack flow for this capture.
          </p>
        )}
      </section>

      <p className="text-sm text-muted-foreground mb-0">
        The story tells what happened; this tab lists it by tactic. See the{' '}
        <Link to={`/analysis/${fileId}/story`}>Story</Link>.
      </p>

      <TacticDrawer
        fileId={fileId!}
        tactic={tactic}
        flows={flows ?? []}
        onHide={() => setSelected(null)}
        onChanged={() => setVersion(v => v + 1)}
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
