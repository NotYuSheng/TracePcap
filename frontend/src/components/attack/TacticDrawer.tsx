import { useState } from 'react';
import { Link } from 'react-router-dom';
import { Button, buttonVariants } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { SideDrawer } from '@components/common/SideDrawer';
import type { CategoryStatus, TechniqueEvidence } from '@/types';
import type { HostAttackFlow } from '@/features/attack/types';
import { adjudicationService } from '@/features/insights/services/adjudicationService';
import { AttackSourceBadge } from './AttackSourceBadge';
import { STATE_LABEL, tacticState } from '@/features/attack/tacticState';
import { TECHNIQUE_ID } from '@/features/attack/tactics';
import './attack.css';
import { cn } from '@/lib/utils';

/** The override questions an analyst's calls are stored under (#1481); see AttackCalls. */
const ADDED = 'attack-technique-added';
const DISMISSED = 'attack-technique-dismissed';
const keyOf = (tacticId: string, techniqueId: string | null) => `${tacticId}:${techniqueId ?? '-'}`;
const rowKey = (t: TechniqueEvidence) =>
  `${t.tacticId}:${t.techniqueId ?? '-'}:${t.source}:${t.basis ?? ''}`;
/** The override's label holds an added technique's name; it takes 100 characters. */
const NAME_MAX = 100;
const FORM_ID = 'attack-call-form';

function apiMessage(err: unknown): string {
  const status = (err as { response?: { status?: number } })?.response?.status;
  if (status === 403) return "You don't have permission to change this capture's answers.";
  return (
    (err as { response?: { data?: { message?: string } } })?.response?.data?.message ??
    "Couldn't save that."
  );
}

type Mode = { kind: 'view' } | { kind: 'add' } | { kind: 'dismiss'; technique: TechniqueEvidence };

interface Props {
  fileId: string;
  tactic: CategoryStatus | null;
  /** Each host's flow, for which hosts took part in this tactic. */
  flows: HostAttackFlow[];
  onHide: () => void;
  onShowFlow: (ip: string) => void;
  /** After an analyst adds, dismisses or removes a tag: reload the capture's tactics. */
  onChanged: () => void;
}

/**
 * One tactic on this capture: its techniques and where each tag came from, where to look, and the
 * analyst's own calls (#1481). Adding or dismissing switches the drawer to a form, Save and Cancel in
 * its footer; the drawer's content is keyed by the tactic, so another tactic starts in view.
 */
export function TacticDrawer(props: Props) {
  const { tactic, onHide } = props;
  return <TacticDrawerBody key={tactic?.key ?? 'none'} {...props} onHide={onHide} />;
}

function TacticDrawerBody({ fileId, tactic, flows, onHide, onShowFlow, onChanged }: Props) {
  const [mode, setMode] = useState<Mode>({ kind: 'view' });
  const [techniqueId, setTechniqueId] = useState('');
  const [name, setName] = useState('');
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const techniques = tactic?.techniques ?? [];
  const hosts = tactic ? flows.filter(h => h.tactics.includes(tactic.attackId ?? '')) : [];
  const state = tactic ? tacticState(tactic) : 'UNCHECKED';
  // Alert and detection-rule tags, which the Conversations ATT&CK filter reads; a check's or an analyst's has none.
  const alertTagged = techniques.some(
    t => t.source === 'RULE' || t.source === 'RULE_CLASS' || t.source === 'DETECTION_RULE'
  );
  const tacticId = tactic?.attackId ?? '';
  const idOk = techniqueId.trim() === '' || TECHNIQUE_ID.test(techniqueId.trim().toUpperCase());

  const open = (m: Mode) => {
    setMode(m);
    setTechniqueId('');
    setName('');
    setReason('');
    setError(null);
  };

  const run = async (call: () => Promise<unknown>) => {
    setBusy(true);
    setError(null);
    try {
      await call();
      setMode({ kind: 'view' });
      onChanged();
    } catch (e) {
      setError(apiMessage(e));
    } finally {
      setBusy(false);
    }
  };

  const submit = (e: React.FormEvent) => {
    e.preventDefault();
    if (mode.kind === 'dismiss') {
      const t = mode.technique;
      void run(() =>
        adjudicationService.setOverride(
          fileId,
          DISMISSED,
          keyOf(t.tacticId, t.techniqueId),
          'DISMISSED',
          reason.trim()
        )
      );
    } else if (mode.kind === 'add') {
      const tech = techniqueId.trim().toUpperCase() || null;
      void run(() =>
        adjudicationService.setOverride(
          fileId,
          ADDED,
          keyOf(tacticId, tech),
          name.trim() || 'added by hand',
          reason.trim()
        )
      );
    }
  };

  const remove = (t: TechniqueEvidence) =>
    run(() => adjudicationService.clearOverride(fileId, ADDED, keyOf(t.tacticId, t.techniqueId)));
  const undo = (techId: string | null) =>
    run(() => adjudicationService.clearOverride(fileId, DISMISSED, keyOf(tacticId, techId)));

  const inForm = mode.kind !== 'view';
  const footer = inForm ? (
    <>
      <Button
        variant="secondary"
        type="button"
        disabled={busy}
        onClick={() => setMode({ kind: 'view' })}
      >
        Cancel
      </Button>
      <Button
        type="submit"
        form={FORM_ID}
        disabled={busy || !reason.trim() || (mode.kind === 'add' && !idOk)}
      >
        {mode.kind === 'add' ? 'Add it' : 'Dismiss it'}
      </Button>
    </>
  ) : undefined;

  return (
    <SideDrawer
      show={tactic != null}
      onHide={onHide}
      titleId="attack-tactic-title"
      footer={footer}
      title={
        tactic ? (
          <span>
            {mode.kind === 'add'
              ? 'Add a technique to '
              : mode.kind === 'dismiss'
                ? 'Dismiss a tag from '
                : ''}
            {tactic.label}{' '}
            <span className="text-muted-foreground font-normal text-sm">{tactic.attackId}</span>
          </span>
        ) : (
          ''
        )
      }
    >
      {tactic && inForm && (
        <form
          id={FORM_ID}
          onSubmit={submit}
          className="flex flex-col gap-4"
          data-testid="attack-call-form"
        >
          {mode.kind === 'dismiss' ? (
            <p className="text-sm mb-0">
              <code>{mode.technique.techniqueId ?? `${mode.technique.tacticId}, tactic only`}</code>{' '}
              {mode.technique.techniqueName ?? ''} comes out of this capture&apos;s tags, wherever
              it&apos;s shown. Undo puts it back.
            </p>
          ) : (
            <>
              <div>
                <Label htmlFor="attack-add-id" className="text-sm mb-1">
                  Technique id (leave empty for the tactic alone)
                </Label>
                <Input
                  id="attack-add-id"
                  value={techniqueId}
                  placeholder="T1071"
                  aria-invalid={!idOk}
                  onChange={e => setTechniqueId(e.target.value)}
                />
                {!idOk && (
                  <div className="text-sm text-destructive">
                    A technique id looks like T1071 or T1071.001.
                  </div>
                )}
              </div>
              <div>
                <Label htmlFor="attack-add-name" className="text-sm mb-1">
                  Its name
                </Label>
                <Input
                  id="attack-add-name"
                  value={name}
                  maxLength={NAME_MAX}
                  placeholder="Application Layer Protocol"
                  onChange={e => setName(e.target.value)}
                />
              </div>
            </>
          )}
          <div>
            <Label htmlFor="attack-call-reason" className="text-sm mb-1">
              {mode.kind === 'dismiss'
                ? "Why isn't it right here?"
                : 'Why: what in this capture shows it'}
            </Label>
            <Textarea
              id="attack-call-reason"
              rows={3}
              value={reason}
              onChange={e => setReason(e.target.value)}
            />
          </div>
          {error && <p className="text-sm text-destructive mb-0">{error}</p>}
        </form>
      )}

      {tactic && !inForm && (
        <div className="flex flex-col gap-6" data-testid="attack-tactic-drawer">
          <div>
            <span className={`attack-status is-${state}`}>{STATE_LABEL[state]}</span>
            {tactic.reason && (
              <p className="text-sm text-muted-foreground mt-2 mb-0">{tactic.reason}</p>
            )}
          </div>

          <section>
            <h3 className="h6 mb-2">Techniques seen</h3>
            {techniques.length === 0 ? (
              <p className="text-sm text-muted-foreground mb-0">
                No technique is tagged for this tactic on this capture.
              </p>
            ) : (
              <ul className="list-none pl-0 flex flex-col gap-2 mb-0">
                {techniques.map(t => (
                  <li key={rowKey(t)} className="border rounded p-2">
                    <div className="flex flex-wrap items-baseline gap-2">
                      <code className="text-sm">{t.techniqueId ?? t.tacticId}</code>
                      <span className="font-semibold text-sm">
                        {t.techniqueName ??
                          (t.techniqueId ? '' : 'Tactic only, no technique claimed')}
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-2 mt-1">
                      <AttackSourceBadge source={t.source} basis={t.basis} />
                      <span className="text-sm text-muted-foreground">{t.evidence}</span>
                    </div>
                    {t.source === 'ANALYST' ? (
                      <Button
                        variant="link"
                        type="button"
                        size="sm"
                        className="p-0"
                        disabled={busy}
                        onClick={() => remove(t)}
                      >
                        Remove
                      </Button>
                    ) : (
                      <Button
                        variant="link"
                        type="button"
                        size="sm"
                        className="p-0"
                        onClick={() => open({ kind: 'dismiss', technique: t })}
                      >
                        I disagree
                      </Button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </section>

          {(tactic.dismissed?.length ?? 0) > 0 && (
            <section data-testid="attack-dismissed">
              <h3 className="h6 mb-2">Dismissed by an analyst</h3>
              <ul className="list-none pl-0 flex flex-col gap-2 mb-0 text-sm">
                {tactic.dismissed!.map(d => (
                  <li
                    key={keyOf(d.tacticId, d.techniqueId)}
                    className="flex flex-wrap gap-2 items-baseline"
                  >
                    <code>{d.techniqueId ?? `${d.tacticId}, tactic only`}</code>
                    <span className="text-muted-foreground">
                      {d.reason}
                      {d.actor ? ` (${d.actor})` : ''}
                    </span>
                    <Button
                      variant="link"
                      type="button"
                      size="sm"
                      className="p-0"
                      disabled={busy}
                      onClick={() => undo(d.techniqueId)}
                    >
                      Undo
                    </Button>
                  </li>
                ))}
              </ul>
            </section>
          )}

          <div>
            <Button variant="outline" type="button" size="sm" onClick={() => open({ kind: 'add' })}>
              Add a technique
            </Button>
            {error && <p className="text-sm text-destructive mt-2 mb-0">{error}</p>}
          </div>

          {(tactic.leads.length > 0 || alertTagged) && (
            <section>
              <h3 className="h6 mb-2">Where to look</h3>
              <ul className="list-none pl-0 flex flex-col gap-1 mb-0 text-sm">
                {alertTagged && (
                  <li>
                    <Link
                      to={`/analysis/${fileId}/conversations?attack=${encodeURIComponent(tactic.attackId ?? '')}`}
                    >
                      Show its conversations
                    </Link>
                    <span className="text-muted-foreground">
                      {' '}
                      · every conversation whose IDS alerts or detection rules carry{' '}
                      {tactic.attackId}
                    </span>
                  </li>
                )}
                {tactic.leads.map(l => (
                  <li key={`${l.label}|${l.query}`}>
                    <Link to={`/analysis/${fileId}/conversations?${l.query}`}>{l.label}</Link>
                    {l.shows && <span className="text-muted-foreground"> · {l.shows}</span>}
                  </li>
                ))}
              </ul>
            </section>
          )}

          {hosts.length > 0 && (
            <section>
              <h3 className="h6 mb-2">Hosts</h3>
              <ul className="list-none pl-0 flex flex-col gap-1 mb-0 text-sm">
                {hosts.map(h => (
                  <li key={h.ip} className="flex flex-wrap gap-2 items-baseline">
                    <code>{h.ip}</code>
                    <button
                      type="button"
                      className={cn(buttonVariants({ variant: 'link', size: 'sm' }), 'p-0')}
                      onClick={() => onShowFlow(h.ip)}
                    >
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
