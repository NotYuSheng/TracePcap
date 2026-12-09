import { useState } from 'react';
import { Button, Form } from '@govtechsg/sgds-react';
import type { CategoryStatus, TechniqueEvidence } from '@/types';
import { adjudicationService } from '@/features/insights/services/adjudicationService';

/** The override question an analyst's ATT&CK calls are stored under (#1481); see AttackOverrides. */
const QUESTION = 'attack-technique';
const keyOf = (tacticId: string, techniqueId: string | null) => `${tacticId}:${techniqueId ?? '-'}`;
const TECHNIQUE = /^T\d{4}(\.\d{3})?$/;

function apiMessage(err: unknown): string {
  const status = (err as { response?: { status?: number } })?.response?.status;
  if (status === 403) return "You don't have permission to change this capture's answers.";
  return (err as { response?: { data?: { message?: string } } })?.response?.data?.message ?? "Couldn't save that.";
}

interface DisagreeProps {
  fileId: string;
  technique: TechniqueEvidence;
  onChanged: () => void;
}

/** "I disagree" on one tag: dismiss it from this capture, with why. */
export function DisagreeButton({ fileId, technique, onChanged }: DisagreeProps) {
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const id = `dismiss-${technique.tacticId}-${technique.techniqueId ?? 'tactic'}-${technique.source}`;
  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await adjudicationService.setOverride(fileId, QUESTION, keyOf(technique.tacticId, technique.techniqueId),
        'DISMISSED', reason.trim());
      setOpen(false);
      onChanged();
    } catch (e) {
      setError(apiMessage(e));
    } finally {
      setBusy(false);
    }
  };
  if (!open) {
    return (
      <Button type="button" variant="link" size="sm" className="p-0" onClick={() => setOpen(true)}>
        I disagree
      </Button>
    );
  }
  return (
    <div className="d-flex flex-column gap-2 mt-2" data-testid="attack-dismiss-form">
      <Form.Label htmlFor={id} className="small mb-0">
        Why isn&apos;t {technique.techniqueId ?? technique.tacticId} right here?
      </Form.Label>
      <Form.Control id={id} as="textarea" rows={2} value={reason} onChange={e => setReason(e.target.value)} />
      {error && <p className="small text-danger mb-0">{error}</p>}
      <div className="d-flex gap-2">
        <Button type="button" size="sm" disabled={busy || !reason.trim()} onClick={save}>Dismiss it</Button>
        <Button type="button" size="sm" variant="outline-secondary" disabled={busy} onClick={() => setOpen(false)}>Cancel</Button>
      </div>
    </div>
  );
}

interface CallsProps {
  fileId: string;
  tactic: CategoryStatus;
  onChanged: () => void;
}

/** Add a technique by hand, and the tags analysts dismissed with an undo (#1481). */
export function TacticCalls({ fileId, tactic, onChanged }: CallsProps) {
  const [adding, setAdding] = useState(false);
  const [techniqueId, setTechniqueId] = useState('');
  const [name, setName] = useState('');
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const tacticId = tactic.attackId ?? '';
  const idOk = techniqueId.trim() === '' || TECHNIQUE.test(techniqueId.trim().toUpperCase());

  const add = async () => {
    setBusy(true);
    setError(null);
    try {
      const tech = techniqueId.trim().toUpperCase() || null;
      await adjudicationService.setOverride(fileId, QUESTION, keyOf(tacticId, tech),
        `ADDED${name.trim() ? `:${name.trim()}` : ''}`, reason.trim());
      setAdding(false);
      setTechniqueId('');
      setName('');
      setReason('');
      onChanged();
    } catch (e) {
      setError(apiMessage(e));
    } finally {
      setBusy(false);
    }
  };
  const undo = async (techId: string | null) => {
    setError(null);
    try {
      await adjudicationService.clearOverride(fileId, QUESTION, keyOf(tacticId, techId));
      onChanged();
    } catch (e) {
      setError(apiMessage(e));
    }
  };

  const dismissed = tactic.dismissed ?? [];
  return (
    <div className="d-flex flex-column gap-3" data-testid="attack-calls">
      {dismissed.length > 0 && (
        <section>
          <h3 className="h6 mb-2">Dismissed by an analyst</h3>
          <ul className="list-unstyled d-flex flex-column gap-2 mb-0 small">
            {dismissed.map(d => (
              <li key={keyOf(d.tacticId, d.techniqueId)} className="d-flex flex-wrap gap-2 align-items-baseline">
                <code>{d.techniqueId ?? `${d.tacticId}, tactic only`}</code>
                <span className="text-muted">
                  {d.reason}
                  {d.actor ? ` (${d.actor})` : ''}
                </span>
                <Button type="button" variant="link" size="sm" className="p-0" onClick={() => undo(d.techniqueId)}>
                  Undo
                </Button>
              </li>
            ))}
          </ul>
        </section>
      )}

      {!adding ? (
        <div>
          <Button type="button" variant="outline-primary" size="sm" onClick={() => setAdding(true)}>
            Add a technique
          </Button>
        </div>
      ) : (
        <section className="d-flex flex-column gap-2" data-testid="attack-add-form">
          <h3 className="h6 mb-0">Add a technique to {tactic.label}</h3>
          <div>
            <Form.Label htmlFor="attack-add-id" className="small mb-1">Technique id (leave empty for the tactic alone)</Form.Label>
            <Form.Control id="attack-add-id" value={techniqueId} placeholder="T1071" isInvalid={!idOk}
              onChange={e => setTechniqueId(e.target.value)} />
            {!idOk && <div className="small text-danger">A technique id looks like T1071 or T1071.001.</div>}
          </div>
          <div>
            <Form.Label htmlFor="attack-add-name" className="small mb-1">Its name</Form.Label>
            <Form.Control id="attack-add-name" value={name} placeholder="Application Layer Protocol"
              onChange={e => setName(e.target.value)} />
          </div>
          <div>
            <Form.Label htmlFor="attack-add-reason" className="small mb-1">Why: what in this capture shows it</Form.Label>
            <Form.Control id="attack-add-reason" as="textarea" rows={2} value={reason}
              onChange={e => setReason(e.target.value)} />
          </div>
          <div className="d-flex gap-2">
            <Button type="button" size="sm" disabled={busy || !idOk || !reason.trim()} onClick={add}>Add it</Button>
            <Button type="button" size="sm" variant="outline-secondary" disabled={busy} onClick={() => setAdding(false)}>Cancel</Button>
          </div>
        </section>
      )}
      {error && <p className="small text-danger mb-0">{error}</p>}
    </div>
  );
}
