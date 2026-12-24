import { RulePreviewPanel } from '@/features/detectionRules/RulePreviewPanel';
import { useEffect, useMemo, useState } from 'react';
import { Button, Col, Form, Row } from '@govtechsg/sgds-react';
import { SideDrawer } from '@components/common/SideDrawer';
import { ATTACK_TACTICS, TECHNIQUE_ID } from '@/features/attack/tactics';
import { Alert } from '@components/common/Alert';
import { Spinner } from '@components/common/Spinner/Spinner';
import {
  detectionRulesService,
  errorMessage,
  fieldErrors,
  toInput,
  type DetectionRule,
  type DetectionRuleInput,
  type RuleMatch,
  type Severity,
} from '@/features/detectionRules/detectionRulesService';

interface RuleEditorModalProps {
  show: boolean;
  /** The rule to edit, or null to create one. */
  rule: DetectionRule | null;
  /** View only: the caller may not change rules. */
  readOnly?: boolean;
  /** Create the rule for this capture only (#925 phase 3), instead of a global rule. */
  fileId?: string;
  /** Create the rule for this network (#925 phase 3), instead of a global rule. */
  networkId?: string;
  onHide: () => void;
  onSaved: () => void;
}

const EMPTY: DetectionRuleInput = {
  name: '',
  description: '',
  severity: 'medium',
  enabled: true,
  match: {},
  payloadContains: [],
  payloadRegex: [],
  matchAll: false,
};

const MATCH_FIELDS: {
  key: keyof RuleMatch;
  label: string;
  placeholder: string;
  numeric?: boolean;
}[] = [
  { key: 'ip', label: 'IP address', placeholder: '203.0.113.42' },
  { key: 'cidr', label: 'CIDR range', placeholder: '10.0.0.0/8' },
  { key: 'srcPort', label: 'Source port', placeholder: '67', numeric: true },
  { key: 'dstPort', label: 'Destination port', placeholder: '4444', numeric: true },
  { key: 'hostname', label: 'Hostname (SNI)', placeholder: '*.evil.com' },
  { key: 'app', label: 'App (nDPI)', placeholder: 'TOR' },
  { key: 'protocol', label: 'Protocol', placeholder: 'TCP' },
  { key: 'ja3', label: 'JA3 hash', placeholder: '32 hex characters' },
];

/** Checks that need no server: they show as you type. The server checks everything again. */
function localErrors(r: DetectionRuleInput): Record<string, string> {
  const e: Record<string, string> = {};
  if (!r.name.trim()) e.name = 'Give the rule a name.';
  const hasMatch = Object.values(r.match).some(
    v => v !== null && v !== undefined && String(v).trim() !== ''
  );
  if (!hasMatch && r.payloadContains.length === 0 && r.payloadRegex.length === 0) {
    e.match = 'Add at least one match field or payload pattern, or the rule never fires.';
  }
  for (const k of ['srcPort', 'dstPort'] as const) {
    const v = r.match[k];
    if (v !== null && v !== undefined && (!Number.isInteger(v) || v < 0 || v > 65535)) {
      e[`match.${k}`] = 'A port is 0 to 65535.';
    }
  }
  if (r.match.ja3 && !/^[0-9a-fA-F]{32}$/.test(r.match.ja3.trim()))
    e['match.ja3'] = 'A JA3 hash is 32 hex characters.';
  r.payloadContains.forEach((p, i) => {
    const v = (p.hex ?? p.ascii ?? '').trim();
    if (!v) e[`payloadContains[${i}]`] = 'Enter the bytes to look for.';
    else if (p.hex !== undefined && p.hex !== null) {
      const h = v
        .toLowerCase()
        .replace(/^0x/, '')
        .replace(/[\s:-]/g, '');
      if (!/^([0-9a-f]{2})+$/.test(h))
        e[`payloadContains[${i}].hex`] = 'Hex bytes are pairs of 0-9 and a-f, such as 48 54 54 50.';
    }
  });
  r.payloadRegex.forEach((p, i) => {
    if (!p.pattern.trim()) e[`payloadRegex[${i}].pattern`] = 'Enter a pattern.';
  });
  const w = r.deviceTypeWeight;
  if (r.deviceType && w !== null && w !== undefined && (!Number.isInteger(w) || w < 1 || w > 100)) {
    e.deviceTypeWeight = 'A weight is 1 to 100.';
  }
  const tech = r.attackTechniqueId?.trim();
  if (tech && !r.attackTacticId) e.attackTechniqueId = 'Choose the tactic the technique falls under.';
  else if (tech && !TECHNIQUE_ID.test(tech.toUpperCase())) e.attackTechniqueId = 'A technique id looks like T1071 or T1071.001.';
  return e;
}

/** The form editor for one detection rule (#925 phase 1). Server errors show next to their field. */
export function RuleEditorModal({
  show,
  rule,
  readOnly = false,
  fileId,
  networkId,
  onHide,
  onSaved,
}: RuleEditorModalProps) {
  const [draft, setDraft] = useState<DetectionRuleInput>(EMPTY);
  const [serverErrors, setServerErrors] = useState<Record<string, string>>({});
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [touched, setTouched] = useState(false);
  // A network rule can't name an ATT&CK tactic yet: the tags are read per capture (#1481).
  const isNetworkRule = rule ? rule.scope === 'NETWORK' : !!networkId;

  useEffect(() => {
    if (show) {
      setDraft(rule ? toInput(rule) : EMPTY);
      setServerErrors({});
      setError(null);
      setTouched(false);
    }
  }, [show, rule]);

  const local = useMemo(() => localErrors(draft), [draft]);
  const scope = rule ? rule.scope : networkId ? 'NETWORK' : fileId ? 'CAPTURE' : 'GLOBAL';
  const captureScope = scope === 'CAPTURE';
  // Local errors show once the user has typed; server errors until the field is changed again.
  const errors = { ...(touched ? local : {}), ...serverErrors };
  const err = (key: string) => errors[key];

  const update = (patch: Partial<DetectionRuleInput>, clear: string[] = []) => {
    setTouched(true);
    setDraft(d => ({ ...d, ...patch }));
    if (clear.length)
      setServerErrors(s =>
        Object.fromEntries(Object.entries(s).filter(([k]) => !clear.some(c => k.startsWith(c))))
      );
  };
  const setMatch = (key: keyof RuleMatch, raw: string, numeric?: boolean) => {
    const value = raw.trim() === '' ? null : numeric ? Number(raw) : raw;
    update({ match: { ...draft.match, [key]: value } }, [`match.${key}`, 'match']);
  };

  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setTouched(true);
    if (Object.keys(local).length) return;
    setSaving(true);
    setError(null);
    try {
      if (rule) await detectionRulesService.update(rule.id, draft);
      else if (networkId) await detectionRulesService.createForNetwork(networkId, draft);
      else if (fileId) await detectionRulesService.createForCapture(fileId, draft);
      else await detectionRulesService.create(draft);
      onSaved();
      onHide();
    } catch (ex) {
      const fields = fieldErrors(ex);
      if (fields) setServerErrors(fields);
      setError(errorMessage(ex, "Couldn't save the rule. Please try again."));
    } finally {
      setSaving(false);
    }
  };

  const payloadCount = draft.payloadContains.length + draft.payloadRegex.length;

  const formId = 'rule-editor-form';
  const title = rule
    ? `${readOnly ? 'Rule' : 'Edit rule'}: ${rule.name}`
    : scope === 'NETWORK'
      ? 'New rule for this network'
      : captureScope
        ? 'New rule for this capture'
        : 'New detection rule';

  // A side drawer: the form scrolls in the body, Save stays in view at the foot.
  return (
    <SideDrawer
      show={show}
      onHide={() => !saving && onHide()}
      title={title}
      titleId="rule-editor-title"
      className="side-drawer-wide"
      footer={
        <>
          {rule && (
            <span className="small text-muted me-auto">
              Version {rule.version} · last changed by {rule.updatedBy}
            </span>
          )}
          <Button type="button" variant="secondary" onClick={onHide} disabled={saving}>
            {readOnly ? 'Close' : 'Cancel'}
          </Button>
          <Button
            type="submit"
            form={formId}
            variant="primary"
            hidden={readOnly}
            disabled={readOnly || saving || (touched && Object.keys(local).length > 0)}
          >
            {saving ? (
              <>
                <Spinner animation="border" size="sm" className="me-2" />
                Saving…
              </>
            ) : (
              'Save'
            )}
          </Button>
        </>
      }
    >
      <form id={formId} onSubmit={save} noValidate>
        <div>
          {error && (
            <Alert variant="danger" className="py-2">
              {error}
            </Alert>
          )}
          <p className="small text-muted">
            {scope === 'NETWORK'
              ? "A network rule flags matching conversations in this network's captures, shown when you view them in this network. It's checked on each capture that joins; for captures already here, re-apply."
              : captureScope
                ? 'A capture rule flags matching conversations in this capture only, straight away, wherever the capture is viewed.'
                : 'A global rule flags every conversation it matches, in every capture analysed from now on.'}{' '}
            It fires when <strong>every</strong> field you fill in matches.
          </p>

          <Row className="g-2 mb-2">
            <Col md={8}>
              <Form.Label htmlFor="rule-name">Name</Form.Label>
              <Form.Control
                id="rule-name"
                value={draft.name}
                onChange={e => update({ name: e.target.value }, ['name'])}
                isInvalid={!!err('name')}
                placeholder="c2_beacon"
                disabled={saving || readOnly}
              />
              <Form.Control.Feedback type="invalid">{err('name')}</Form.Control.Feedback>
              <Form.Text muted>Shown on every conversation the rule matches.</Form.Text>
            </Col>
            <Col md={4}>
              <Form.Label htmlFor="rule-severity">Severity</Form.Label>
              <Form.Select
                id="rule-severity"
                value={draft.severity}
                onChange={e => update({ severity: e.target.value as Severity }, ['severity'])}
                isInvalid={!!err('severity')}
                disabled={saving || readOnly}
              >
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </Form.Select>
            </Col>
          </Row>
          <Form.Group className="mb-2">
            <Form.Label htmlFor="rule-description">Description</Form.Label>
            <Form.Control
              id="rule-description"
              as="textarea"
              rows={2}
              value={draft.description ?? ''}
              onChange={e => update({ description: e.target.value })}
              disabled={saving || readOnly}
            />
          </Form.Group>
          <Form.Check
            type="switch"
            id="rule-enabled"
            className="mb-3"
            label="Enabled"
            checked={draft.enabled}
            onChange={e => update({ enabled: e.target.checked })}
            disabled={saving || readOnly}
          />

          <h6 className="mb-1">Match</h6>
          {err('match') && (
            <div className="text-danger small mb-1" data-testid="rule-match-error">
              {err('match')}
            </div>
          )}
          <Row className="g-2 mb-3">
            {MATCH_FIELDS.map(f => (
              <Col md={6} key={f.key}>
                <Form.Label htmlFor={`rule-match-${f.key}`} className="small mb-0">
                  {f.label}
                </Form.Label>
                <Form.Control
                  id={`rule-match-${f.key}`}
                  size="sm"
                  type={f.numeric ? 'number' : 'text'}
                  placeholder={f.placeholder}
                  value={draft.match[f.key] ?? ''}
                  onChange={e => setMatch(f.key, e.target.value, f.numeric)}
                  isInvalid={!!err(`match.${f.key}`)}
                  disabled={saving || readOnly}
                />
                <Form.Control.Feedback type="invalid">
                  {err(`match.${f.key}`)}
                </Form.Control.Feedback>
              </Col>
            ))}
          </Row>

          <h6 className="mb-1">Payload</h6>
          <p className="small text-muted mb-2">
            Look inside the packets' payloads: bytes or text they contain, or a regular expression.
          </p>
          {draft.payloadContains.map((p, i) => {
            const isHex = p.hex !== undefined && p.hex !== null;
            const key = `payloadContains[${i}]`;
            const msg = err(`${key}.hex`) ?? err(key);
            return (
              <Row className="g-2 mb-1 align-items-start" key={`pc-${i}`}>
                <Col xs={3}>
                  <Form.Select
                    size="sm"
                    aria-label={`Payload pattern ${i + 1} type`}
                    value={isHex ? 'hex' : 'ascii'}
                    onChange={e => {
                      const v = (p.hex ?? p.ascii ?? '') as string;
                      const next = [...draft.payloadContains];
                      next[i] = e.target.value === 'hex' ? { hex: v } : { ascii: v };
                      update({ payloadContains: next }, [key]);
                    }}
                    disabled={saving || readOnly}
                  >
                    <option value="ascii">Contains text</option>
                    <option value="hex">Contains hex</option>
                  </Form.Select>
                </Col>
                <Col>
                  <Form.Control
                    size="sm"
                    aria-label={`Payload pattern ${i + 1}`}
                    className={isHex ? 'font-monospace' : undefined}
                    value={(p.hex ?? p.ascii ?? '') as string}
                    onChange={e => {
                      const next = [...draft.payloadContains];
                      next[i] = isHex ? { hex: e.target.value } : { ascii: e.target.value };
                      update({ payloadContains: next }, [key]);
                    }}
                    isInvalid={!!msg}
                    disabled={saving || readOnly}
                  />
                  <Form.Control.Feedback type="invalid">{msg}</Form.Control.Feedback>
                </Col>
                <Col xs="auto">
                  <Button
                    size="sm"
                    variant="outline-danger"
                    aria-label={`Remove payload pattern ${i + 1}`}
                    onClick={() =>
                      update({ payloadContains: draft.payloadContains.filter((_, j) => j !== i) }, [
                        'payloadContains',
                      ])
                    }
                    disabled={saving || readOnly}
                  >
                    <i className="bi bi-x" aria-hidden="true" />
                  </Button>
                </Col>
              </Row>
            );
          })}
          {draft.payloadRegex.map((p, i) => {
            const key = `payloadRegex[${i}].pattern`;
            return (
              <Row className="g-2 mb-1 align-items-start" key={`re-${i}`}>
                <Col xs={3} className="small pt-1">
                  Matches regex
                </Col>
                <Col>
                  <Form.Control
                    size="sm"
                    className="font-monospace"
                    aria-label={`Regex ${i + 1}`}
                    value={p.pattern}
                    onChange={e => {
                      const next = [...draft.payloadRegex];
                      next[i] = { ...p, pattern: e.target.value };
                      update({ payloadRegex: next }, [key]);
                    }}
                    isInvalid={!!err(key)}
                    disabled={saving || readOnly}
                  />
                  <Form.Control.Feedback type="invalid">{err(key)}</Form.Control.Feedback>
                  <Form.Check
                    id={`rule-regex-ci-${i}`}
                    className="small"
                    label="Ignore case"
                    checked={p.caseInsensitive}
                    onChange={e => {
                      const next = [...draft.payloadRegex];
                      next[i] = { ...p, caseInsensitive: e.target.checked };
                      update({ payloadRegex: next });
                    }}
                    disabled={saving || readOnly}
                  />
                </Col>
                <Col xs="auto">
                  <Button
                    size="sm"
                    variant="outline-danger"
                    aria-label={`Remove regex ${i + 1}`}
                    onClick={() =>
                      update({ payloadRegex: draft.payloadRegex.filter((_, j) => j !== i) }, [
                        'payloadRegex',
                      ])
                    }
                    disabled={saving || readOnly}
                  >
                    <i className="bi bi-x" aria-hidden="true" />
                  </Button>
                </Col>
              </Row>
            );
          })}
          <div className="d-flex gap-2 mt-1 mb-2">
            <Button
              size="sm"
              variant="outline-secondary"
              onClick={() =>
                update({ payloadContains: [...draft.payloadContains, { ascii: '' }] }, ['match'])
              }
              disabled={saving || readOnly}
            >
              <i className="bi bi-plus me-1" aria-hidden="true" />
              Bytes or text
            </Button>
            <Button
              size="sm"
              variant="outline-secondary"
              onClick={() =>
                update(
                  {
                    payloadRegex: [...draft.payloadRegex, { pattern: '', caseInsensitive: false }],
                  },
                  ['match']
                )
              }
              disabled={saving || readOnly}
            >
              <i className="bi bi-plus me-1" aria-hidden="true" />
              Regex
            </Button>
          </div>
          {payloadCount > 1 && (
            <Form.Check
              id="rule-match-all"
              className="small"
              label="Require every payload pattern (otherwise any one is enough)"
              checked={draft.matchAll}
              onChange={e => update({ matchAll: e.target.checked })}
              disabled={saving || readOnly}
            />
          )}

          {!readOnly && (
            <RulePreviewPanel
              draft={draft}
              defaultFileId={fileId ?? rule?.fileId ?? undefined}
              canTest={Object.keys(local).length === 0}
            />
          )}

          <h6 className="mb-1 mt-3">Classification hint</h6>
          <p className="small text-muted mb-2">
            Optional: hosts this rule matches are probably a certain kind of device. It's a weighted
            vote in device classification, shown in the host's evidence, not an override: other
            signals add 5 to 35 each, and a label you set on a host still wins. The vote goes to the
            host that matched the rule's IP or CIDR, else the one on its port, else both ends.
          </p>
          <p className="small text-muted mb-2" data-testid="rule-hint-timing">
            Global and capture rules vote (a network rule's hint doesn't). After a change,
            <strong> Re-apply</strong> re-scores captures already analysed: an automatic device type
            can change, and is listed in Re-apply's result; an analyst's label is never changed, but
            is marked stale if the evidence now points elsewhere.
          </p>
          <Row className="g-2 mb-2">
            <Col md={8}>
              <Form.Label htmlFor="rule-device-type" className="small mb-0">
                Device type
              </Form.Label>
              <Form.Control
                id="rule-device-type"
                size="sm"
                list="rule-device-type-options"
                placeholder="e.g. IOT, or CCTV Camera"
                value={draft.deviceType ?? ''}
                onChange={e => update({ deviceType: e.target.value || null }, ['deviceType'])}
                isInvalid={!!err('deviceType')}
                disabled={saving || readOnly}
              />
              <datalist id="rule-device-type-options">
                {[
                  'ROUTER',
                  'MOBILE',
                  'LAPTOP_DESKTOP',
                  'SERVER',
                  'IOT',
                  'DNS_SERVER',
                  'WEB_SERVER',
                  'API_SERVER',
                ].map(t => (
                  <option key={t} value={t} />
                ))}
              </datalist>
            </Col>
            <Col md={4}>
              <Form.Label htmlFor="rule-device-weight" className="small mb-0">
                Weight
              </Form.Label>
              <Form.Control
                id="rule-device-weight"
                size="sm"
                type="number"
                min={1}
                max={100}
                placeholder="40"
                value={draft.deviceTypeWeight ?? ''}
                onChange={e =>
                  update(
                    { deviceTypeWeight: e.target.value === '' ? null : Number(e.target.value) },
                    ['deviceTypeWeight']
                  )
                }
                isInvalid={!!err('deviceTypeWeight')}
                disabled={saving || readOnly || !draft.deviceType}
              />
              <Form.Control.Feedback type="invalid">
                {err('deviceTypeWeight')}
              </Form.Control.Feedback>
            </Col>
          </Row>

          {/* ATT&CK (#1481): what its matches show, on the ATT&CK tab and in the conversation filter. */}
          {!isNetworkRule && (
            <>
          <Form.Label className="small fw-semibold mb-0 mt-3">MITRE ATT&amp;CK</Form.Label>
          <p className="small text-muted mb-2">
            The tactic, and optionally the technique, a match shows. Its matches then tag that tactic on
            the ATT&amp;CK tab, as <em>Detection rule</em>, and the conversation filter finds them.
          </p>
          <Row className="g-2 mb-2">
            <Col md={7}>
              <Form.Label htmlFor="rule-attack-tactic" className="small mb-0">Tactic</Form.Label>
              <Form.Select
                id="rule-attack-tactic"
                size="sm"
                value={draft.attackTacticId ?? ''}
                onChange={e => update(
                  { attackTacticId: e.target.value || null, ...(e.target.value ? {} : { attackTechniqueId: null }) },
                  ['attackTacticId', 'attackTechniqueId'])}
                isInvalid={!!err('attackTacticId')}
                disabled={saving || readOnly}
              >
                <option value="">None</option>
                {ATTACK_TACTICS.map(t => (
                  <option key={t.id} value={t.id}>{t.id} {t.name}</option>
                ))}
              </Form.Select>
              <Form.Control.Feedback type="invalid">{err('attackTacticId')}</Form.Control.Feedback>
            </Col>
            <Col md={5}>
              <Form.Label htmlFor="rule-attack-technique" className="small mb-0">Technique</Form.Label>
              <Form.Control
                id="rule-attack-technique"
                size="sm"
                placeholder="e.g. T1071"
                value={draft.attackTechniqueId ?? ''}
                onChange={e => update({ attackTechniqueId: e.target.value || null }, ['attackTechniqueId'])}
                isInvalid={!!err('attackTechniqueId')}
                disabled={saving || readOnly || !draft.attackTacticId}
              />
              <Form.Control.Feedback type="invalid">{err('attackTechniqueId')}</Form.Control.Feedback>
            </Col>
          </Row>
            </>
          )}
        </div>
      </form>
    </SideDrawer>
  );
}
