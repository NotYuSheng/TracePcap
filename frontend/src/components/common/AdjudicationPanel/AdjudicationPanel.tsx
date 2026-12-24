import { SideDrawer } from '@components/common/SideDrawer';
import { useEffect, useRef, useState } from 'react';
import { Button, buttonVariants } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { NativeSelect } from '@/components/ui/native-select';
import { Alert } from '@components/common/Alert';
import { Spinner } from '@components/common/Spinner/Spinner';
import { PermissionLock } from '@components/common/PermissionLock';
import { usePermission } from '@/features/me/useMe';
import {
  adjudicationService,
  type AdjudicationOverride,
  type AdjudicationEvidence,
} from '@/features/insights/services/adjudicationService';
import { currentUsername } from '@/auth/tokenStore';
import { badgeVariants } from '@/components/ui/badge';
import { cn } from '@/lib/utils';
import {
  CheckIcon,
  CirclePlusIcon,
  LockIcon,
  PencilIcon,
  RotateCcwIcon,
  SaveIcon,
  Trash2Icon,
  TriangleAlertIcon,
  UserCheckIcon,
} from 'lucide-react';

/** One candidate answer with the reasons that voted for it. */
export interface AdjudicationCandidate {
  label: string;
  source: string;
  score: number;
  reasons?: string[];
}

/** The current adjudicated verdict, as the caller already has it (e.g. from the host-identity read). */
export interface AdjudicationVerdict {
  label: string;
  basis: 'HUMAN' | 'MACHINE';
  /** 0-100 when this verdict is scored; undefined for axes that aren't (e.g. Service/Behaviour). */
  confidence?: number;
  contested: boolean;
  candidates?: AdjudicationCandidate[];
}

interface Props {
  fileId: string;
  /** The backend Adjudicator.question() key, e.g. "host-identity". */
  question: string;
  entityKey: string;
  /** Human-friendly heading, e.g. "Identity". */
  title: string;
  verdict: AdjudicationVerdict;
  /** Called after an override/evidence change so the parent can re-fetch the verdict. */
  onChanged: () => void;
  /**
   * Predefined label choices for override/evidence. When set, those fields become a dropdown of
   * these options plus "Other…" (free text); when omitted they stay free-text. (#499)
   */
  labelOptions?: string[];
  /** Where the machine verdict came from, for its badge; defaults to classification. */
  basisNote?: string;
  /**
   * Whether analysts can append evidence. False for a question nothing re-adjudicates from evidence
   * (host-os, #1487): evidence filed there would be stored and change nothing.
   */
  allowEvidence?: boolean;
}

/** A label input that is a dropdown of known options + "Other…" free-text, or plain text if none. */
function LabelField({
  value,
  onChange,
  options,
  placeholder,
}: {
  value: string;
  onChange: (v: string) => void;
  options?: string[];
  placeholder: string;
}) {
  const OTHER = '__other__';
  // The dropdown mode is DERIVED from the value on every render (a value outside the known options
  // means free-text), so an externally changed/reset value can never desync the dropdown. The only
  // state kept is the user's explicit "Other…" choice while its text is still empty/option-shaped.
  const [otherSelected, setOtherSelected] = useState(false);
  const isOtherValue = !!value && options != null && !options.includes(value);
  const mode = otherSelected || isOtherValue ? OTHER : value;
  if (!options || options.length === 0) {
    return (
      <Input
        className="h-8 text-sm mb-2"
        placeholder={placeholder}
        value={value}
        onChange={e => onChange(e.target.value)}
      />
    );
  }
  return (
    <>
      <NativeSelect
        size="sm"
        className="mb-2"
        value={mode}
        onChange={e => {
          const v = e.target.value;
          setOtherSelected(v === OTHER);
          onChange(v === OTHER ? '' : v);
        }}
      >
        <option value="">Select a label…</option>
        {options.map(o => (
          <option key={o} value={o}>
            {o}
          </option>
        ))}
        <option value={OTHER}>Other…</option>
      </NativeSelect>
      {mode === OTHER && (
        <Input
          className="h-8 text-sm mb-2"
          placeholder={placeholder}
          value={value}
          onChange={e => onChange(e.target.value)}
        />
      )}
    </>
  );
}

/**
 * One panel for any adjudicated question (adjudication explainability): the verdict, WHY (candidates
 * + reasons), a human override ("I disagree"), analyst evidence-append, and the audit trail. Keyed
 * by `question`, so the same component serves host-identity today and any future adjudicated
 * question with no changes.
 */
export function AdjudicationPanel({
  fileId,
  question,
  entityKey,
  title,
  verdict,
  onChanged,
  labelOptions,
  basisNote = 'Adjudicated from classification',
  allowEvidence = true,
}: Props) {
  const [override, setOverride] = useState<AdjudicationOverride | null>(null);
  // Roles (#915): without Override an answer, the answer and its evidence stay visible, read-only.
  const canOverride = usePermission('OVERRIDE_ANSWERS');
  const locked = !canOverride.allowed;
  const [evidence, setEvidence] = useState<AdjudicationEvidence[]>([]);
  const [loading, setLoading] = useState(true);

  const [overriding, setOverriding] = useState(false);
  const [overrideLabel, setOverrideLabel] = useState('');
  const [overrideRationale, setOverrideRationale] = useState('');

  const [addingEvidence, setAddingEvidence] = useState(false);
  const [evLabel, setEvLabel] = useState('');
  const [evWeight, setEvWeight] = useState(40);
  const [evReason, setEvReason] = useState('');
  // Id of the evidence being edited (reuses the add-evidence modal); null = adding new.
  const [editingEvidenceId, setEditingEvidenceId] = useState<number | null>(null);

  const [busy, setBusy] = useState(false);
  // Last failed action, surfaced to the analyst — a silent failure reads as "my click did nothing".
  const [actionError, setActionError] = useState<string | null>(null);

  // Author of the current session — only the author of a piece of evidence may edit/delete it.
  const me = currentUsername();

  const resetEvidenceForm = () => {
    setAddingEvidence(false);
    setEditingEvidenceId(null);
    setEvLabel('');
    setEvReason('');
    setEvWeight(40);
  };

  // Monotonic sequence guarding refresh commits: the panel is reused across entities, so a slow
  // response for node A must not land after the panel has moved on to node B.
  const refreshSeq = useRef(0);
  const refresh = () => {
    const seq = ++refreshSeq.current;
    setLoading(true);
    Promise.all([
      adjudicationService.getOverride(fileId, question, entityKey),
      adjudicationService.listEvidence(fileId, question, entityKey),
    ])
      .then(([o, ev]) => {
        if (seq !== refreshSeq.current) return; // superseded — a newer entity/refresh owns the panel
        setOverride(o);
        setEvidence(ev);
      })
      .catch(err => {
        if (seq !== refreshSeq.current) return;
        console.error('Failed to load adjudication data:', err);
        setActionError('Failed to load adjudication data. Please retry.');
      })
      .finally(() => {
        if (seq === refreshSeq.current) setLoading(false);
      });
  };

  useEffect(() => {
    // The panel is reused across entities (NodeDetails is not remounted per node) — drop any
    // open editor, drafts, and stale error so node B never shows node A's half-typed override.
    setOverriding(false);
    setOverrideLabel('');
    setOverrideRationale('');
    resetEvidenceForm();
    setActionError(null);
    refresh();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fileId, question, entityKey]);

  /** Wraps an action handler: clears the previous error, surfaces a failure to the analyst. */
  const runAction = async (label: string, action: () => Promise<void>) => {
    setBusy(true);
    setActionError(null);
    try {
      await action();
    } catch (err) {
      console.error(`${label} failed:`, err);
      setActionError(
        `${label} failed${err instanceof Error && err.message ? `: ${err.message}` : ''}. Please retry.`
      );
    } finally {
      setBusy(false);
    }
  };

  const handleSaveOverride = () => {
    if (!overrideLabel.trim()) return;
    return runAction('Saving the override', async () => {
      await adjudicationService.setOverride(
        fileId,
        question,
        entityKey,
        overrideLabel.trim(),
        overrideRationale.trim() || undefined
      );
      setOverriding(false);
      setOverrideLabel('');
      setOverrideRationale('');
      refresh();
      onChanged();
    });
  };

  /** Resolve a contested verdict by confirming one candidate — a hard human override that both sets
   *  the label and clears the contested flag (#499). */
  const handleResolve = (label: string) =>
    runAction('Confirming the label', async () => {
      await adjudicationService.setOverride(
        fileId,
        question,
        entityKey,
        label,
        'Resolved a contested verdict'
      );
      refresh();
      onChanged();
    });

  const handleClearOverride = () =>
    runAction('Reverting the override', async () => {
      await adjudicationService.clearOverride(fileId, question, entityKey);
      refresh();
      onChanged();
    });

  const handleSaveEvidence = () => {
    if (!evLabel.trim() || !evReason.trim()) return;
    return runAction('Saving evidence', async () => {
      if (editingEvidenceId != null) {
        await adjudicationService.updateEvidence(
          fileId,
          question,
          entityKey,
          editingEvidenceId,
          evLabel.trim(),
          evWeight,
          evReason.trim()
        );
      } else {
        await adjudicationService.appendEvidence(
          fileId,
          question,
          entityKey,
          evLabel.trim(),
          evWeight,
          evReason.trim()
        );
      }
      resetEvidenceForm();
      refresh();
      onChanged();
    });
  };

  const handleEditEvidence = (ev: AdjudicationEvidence) => {
    setEditingEvidenceId(ev.id);
    setEvLabel(ev.label);
    setEvWeight(ev.weight);
    setEvReason(ev.reason);
    setAddingEvidence(true);
  };

  const handleDeleteEvidence = (ev: AdjudicationEvidence) =>
    runAction('Deleting evidence', async () => {
      await adjudicationService.deleteEvidence(fileId, question, entityKey, ev.id);
      refresh();
      onChanged();
    });

  const attributed = (actor: string) => (actor && actor !== 'system' ? actor : 'an analyst');

  return (
    <div className="mb-6">
      <h6 className="border-b pb-1 mb-2 flex items-center justify-between">
        <span>{title}</span>
        {!loading && !override && !overriding && (
          <Button
            variant="outline"
            size="sm"
            className="py-0"
            style={{ fontSize: '0.75rem' }}
            onClick={() => {
              setOverriding(true);
              setOverrideLabel('');
            }}
            disabled={locked}
          >
            <PencilIcon className="mr-1" aria-hidden="true" />I disagree
          </Button>
        )}
      </h6>
      {locked && (
        <p className="text-sm text-muted-foreground mb-2" data-testid="override-locked">
          <LockIcon aria-hidden="true" className="mr-1" />
          You can see this answer and its evidence but not change them.
          <PermissionLock action="OVERRIDE_ANSWERS" />
        </p>
      )}

      {loading && <div className="text-muted-foreground text-sm italic">Loading…</div>}

      {actionError && (
        <Alert variant="danger" className="flex items-start gap-2 p-2 mb-2 text-sm">
          <TriangleAlertIcon className="mt-1 shrink-0" aria-hidden="true" />
          <span>{actionError}</span>
        </Alert>
      )}

      {!loading && (
        <>
          {/* Verdict badge */}
          <div className="mb-2">
            <span
              className={cn(
                badgeVariants({ variant: 'secondary' }),
                `${override ? 'bg-primary' : verdict.contested ? 'bg-warning text-dark' : verdict.basis === 'HUMAN' ? 'bg-primary' : 'bg-secondary'}`
              )}
              title={
                override
                  ? `Overridden by ${attributed(override.actor)}`
                  : verdict.contested
                    ? 'Contested — the candidates below disagree'
                    : verdict.basis === 'HUMAN'
                      ? 'Confirmed by an analyst'
                      : verdict.confidence != null
                        ? `${basisNote} (confidence ${verdict.confidence}%)`
                        : basisNote
              }
            >
              {override || verdict.basis === 'HUMAN' ? '✓ ' : ''}
              {/* An override wins the label outright — show what the analyst chose, not the stale
                  machine verdict (the per-axis panels don't re-fetch their verdict). */}
              {override ? override.label : verdict.label}
              {verdict.contested && !override ? ' ⚠ contested' : ''}
            </span>
            {!override && verdict.basis === 'MACHINE' && verdict.confidence != null && (
              <span className="text-muted-foreground ml-2" style={{ fontSize: '0.72rem' }}>
                {verdict.confidence}% confidence
              </span>
            )}
          </div>

          {/* Contested → the analyst validates the discrepancy by confirming a winner. Picking one
              becomes a hard human override, which resolves the label and clears the flag (#499). */}
          {verdict.contested && !override && (
            <Alert variant="warning" className="p-2 mb-2 text-sm">
              <div className="mb-1">
                <TriangleAlertIcon className="mr-1" aria-hidden="true" />
                <strong>Contested</strong> — the signals disagree. Confirm the correct answer:
              </div>
              <div className="flex flex-wrap gap-1">
                {(verdict.candidates && verdict.candidates.length > 0
                  ? verdict.candidates.map(c => c.label)
                  : [verdict.label]
                ).map(label => (
                  <Button
                    variant="outline"
                    key={label}
                    size="sm"
                    className="py-0"
                    style={{ fontSize: '0.72rem' }}
                    onClick={() => handleResolve(label)}
                    disabled={busy || locked}
                  >
                    <CheckIcon className="mr-1" aria-hidden="true" />
                    {label}
                  </Button>
                ))}
                {/* None of the candidates is right — set a different answer via the override editor. */}
                <Button
                  variant="outline"
                  size="sm"
                  className="py-0"
                  style={{ fontSize: '0.72rem' }}
                  onClick={() => {
                    setOverriding(true);
                    setOverrideLabel('');
                  }}
                  disabled={busy || locked}
                >
                  <PencilIcon className="mr-1" aria-hidden="true" />
                  Other…
                </Button>
              </div>
            </Alert>
          )}

          {/* Stale carried-forward override (#499 monitor mode): the evidence drifted since the
              analyst set this override on a prior snapshot — they should re-validate it. */}
          {override?.staleSince && (
            <Alert variant="warning" className="p-2 mb-2 text-sm">
              <div>
                <TriangleAlertIcon className="mr-1" aria-hidden="true" />
                <strong>Stale</strong> — evidence changed since this was set
                {override.staleFields && override.staleFields.length > 0 && (
                  <>: {override.staleFields.join('; ')}</>
                )}
                . Re-affirm the answer, or revert to the machine verdict below.
              </div>
              <Button
                variant="outline"
                size="sm"
                className="py-0 mt-1"
                style={{ fontSize: '0.72rem' }}
                onClick={() =>
                  runAction('Re-affirming the override', async () => {
                    // Re-saving the same answer flips the row to MANUAL server-side, clearing the
                    // stale flags and re-baselining drift from this snapshot.
                    await adjudicationService.setOverride(
                      fileId,
                      question,
                      entityKey,
                      override.label,
                      override.rationale ?? undefined
                    );
                    refresh();
                    onChanged();
                  })
                }
                disabled={busy || locked}
              >
                <CheckIcon className="mr-1" aria-hidden="true" />
                Re-affirm “{override.label}”
              </Button>
            </Alert>
          )}

          {/* Override state + clear */}
          {override && (
            <Alert variant="info" className="p-2 mb-2 text-sm">
              <div>
                <UserCheckIcon className="mr-1" aria-hidden="true" />
                Overridden by <strong>{attributed(override.actor)}</strong>
                {override.rationale && <>: {override.rationale}</>}
              </div>
              <Button
                variant="link"
                size="sm"
                className="p-0 mt-1 text-muted-foreground"
                style={{ fontSize: '0.72rem' }}
                onClick={handleClearOverride}
                disabled={busy || locked}
              >
                <RotateCcwIcon className="mr-1" aria-hidden="true" />
                Revert to machine verdict
              </Button>
            </Alert>
          )}

          {/* Override editor */}
          {overriding && (
            <div className="mb-2 p-2 rounded border">
              <LabelField
                value={overrideLabel}
                onChange={setOverrideLabel}
                options={labelOptions}
                placeholder="Correct label (e.g. Domain Controller)"
              />
              <Textarea
                rows={2}
                className="mb-2"
                placeholder="Why (optional)"
                value={overrideRationale}
                onChange={e => setOverrideRationale(e.target.value)}
              />
              <div className="flex gap-2">
                <Button
                  size="sm"
                  className="py-0"
                  style={{ fontSize: '0.75rem' }}
                  onClick={handleSaveOverride}
                  disabled={busy || locked || !overrideLabel.trim()}
                >
                  {busy ? (
                    <>
                      <Spinner size="sm" className="mr-1" />
                      Saving…
                    </>
                  ) : (
                    <>
                      <SaveIcon className="mr-1" aria-hidden="true" />
                      Save override
                    </>
                  )}
                </Button>
                <Button
                  variant="outline"
                  size="sm"
                  className="py-0"
                  style={{ fontSize: '0.75rem' }}
                  onClick={() => setOverriding(false)}
                  disabled={busy || locked}
                >
                  Cancel
                </Button>
              </div>
            </div>
          )}

          {/* Why — candidates + reasons */}
          {verdict.candidates && verdict.candidates.length > 0 && (
            <div className="mb-2">
              <div
                className="text-muted-foreground mb-1"
                style={{ fontSize: '0.72rem', fontWeight: 600 }}
              >
                Why
              </div>
              {verdict.candidates.map(c => (
                <div key={c.label} style={{ fontSize: '0.72rem' }} className="mb-1">
                  <span className="font-semibold">{c.label}</span>
                  <span className="text-muted-foreground"> ({c.score})</span>
                  {(c.reasons?.length ?? 0) > 0 && (
                    <ul className="mb-0 pl-4 text-muted-foreground">
                      {c.reasons!.map((r, i) => (
                        <li key={i}>{r}</li>
                      ))}
                    </ul>
                  )}
                </div>
              ))}
            </div>
          )}

          {/* Evidence trail + add */}
          {allowEvidence && (
            <div>
              <div className="flex items-center justify-between">
                <span
                  className="text-muted-foreground"
                  style={{ fontSize: '0.72rem', fontWeight: 600 }}
                >
                  Analyst evidence{evidence.length > 0 ? ` (${evidence.length})` : ''}
                </span>
                {!addingEvidence && (
                  <Button
                    variant="link"
                    size="sm"
                    className="p-0 text-muted-foreground"
                    style={{ fontSize: '0.72rem' }}
                    onClick={() => {
                      setEditingEvidenceId(null);
                      setEvLabel('');
                      setEvWeight(40);
                      setEvReason('');
                      setAddingEvidence(true);
                    }}
                    disabled={locked}
                  >
                    <CirclePlusIcon className="mr-1" aria-hidden="true" />
                    Add evidence
                  </Button>
                )}
              </div>

              {evidence.length > 0 ? (
                <ul className="mb-1 pl-4 text-muted-foreground" style={{ fontSize: '0.72rem' }}>
                  {evidence.map(ev => (
                    <li key={ev.id}>
                      <strong>{ev.label}</strong> (+{ev.weight}) — {ev.reason}
                      <span className="italic"> · {attributed(ev.actor)}</span>
                      {ev.actor === me && !locked && (
                        <>
                          {' '}
                          <button
                            type="button"
                            aria-label="Edit evidence"
                            className={cn(
                              buttonVariants({ variant: 'link' }),
                              'p-0 ml-1 text-muted-foreground align-baseline'
                            )}
                            style={{ fontSize: 'inherit' }}
                            onClick={() => handleEditEvidence(ev)}
                          >
                            <PencilIcon aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            aria-label="Delete evidence"
                            className={cn(
                              buttonVariants({ variant: 'link' }),
                              'p-0 ml-1 text-muted-foreground align-baseline'
                            )}
                            style={{ fontSize: 'inherit' }}
                            onClick={() => handleDeleteEvidence(ev)}
                          >
                            <Trash2Icon aria-hidden="true" />
                          </button>
                        </>
                      )}
                    </li>
                  ))}
                </ul>
              ) : (
                <p className="text-muted-foreground italic mb-1" style={{ fontSize: '0.72rem' }}>
                  No analyst evidence added.
                </p>
              )}
            </div>
          )}

          {/* Add-evidence popup — shared by Identity and every per-axis panel (#499). */}
          <SideDrawer
            show={addingEvidence}
            onHide={() => !busy && resetEvidenceForm()}
            closable={!busy}
            title={
              <>
                {editingEvidenceId != null ? 'Edit' : 'Add'} evidence · {title}
              </>
            }
            titleId="evidence-edit-title"
            footer={
              <>
                <Button
                  variant="outline"
                  size="sm"
                  onClick={resetEvidenceForm}
                  disabled={busy || locked}
                >
                  Cancel
                </Button>
                <Button
                  size="sm"
                  onClick={handleSaveEvidence}
                  disabled={busy || locked || !evLabel.trim() || !evReason.trim()}
                >
                  {busy ? (
                    <>
                      <Spinner size="sm" className="mr-1" />
                      Saving…
                    </>
                  ) : (
                    <>
                      <CheckIcon className="mr-1" aria-hidden="true" />
                      {editingEvidenceId != null ? 'Save changes' : 'Add evidence'}
                    </>
                  )}
                </Button>
              </>
            }
          >
            <Label className="text-sm mb-1">Supports which label</Label>
            <LabelField
              value={evLabel}
              onChange={setEvLabel}
              options={labelOptions}
              placeholder="e.g. SERVER"
            />
            <Label className="text-sm mb-1">Weight: {evWeight}</Label>
            <input
              type="range"
              min={1}
              max={100}
              value={evWeight}
              onChange={e => setEvWeight(Number(e.target.value))}
              className="mb-1 w-full accent-[var(--primary)]"
            />
            <div className="text-muted-foreground mb-4" style={{ fontSize: '0.7rem' }}>
              Scale it against the scores in “Why” above: a weak or secondhand hint is usually under
              20, a solid single observation (comparable to one machine signal) is around 40–60, and
              70+ should mean you are about as sure as the strongest signal already shown.
            </div>
            <Label className="text-sm mb-1">Reason (required)</Label>
            <Textarea
              rows={3}
              className="mb-2"
              placeholder="e.g. confirmed running sshd out-of-band"
              value={evReason}
              onChange={e => setEvReason(e.target.value)}
            />
            <div className="text-muted-foreground" style={{ fontSize: '0.72rem' }}>
              Evidence informs the vote and shows in the trail — it does not override the machine.
              Use “I disagree” to set the answer directly.
            </div>
          </SideDrawer>
        </>
      )}
    </div>
  );
}
