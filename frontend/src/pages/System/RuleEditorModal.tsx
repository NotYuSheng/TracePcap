import { RulePreviewPanel } from '@/features/detectionRules/RulePreviewPanel';
import { useEffect, useMemo, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { NativeSelect } from '@/components/ui/native-select';
import { Check } from '@components/common/Check';
import { cn } from '@/lib/utils';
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
import { PlusIcon, XIcon } from 'lucide-react';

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
  if (tech && !r.attackTacticId)
    e.attackTechniqueId = 'Choose the tactic the technique falls under.';
  else if (tech && !TECHNIQUE_ID.test(tech.toUpperCase()))
    e.attackTechniqueId = 'A technique id looks like T1071 or T1071.001.';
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
            <span className="text-sm text-muted-foreground mr-auto">
              Version {rule.version} · last changed by {rule.updatedBy}
            </span>
          )}
          <Button variant="secondary" type="button" onClick={onHide} disabled={saving}>
            {readOnly ? 'Close' : 'Cancel'}
          </Button>
          <Button
            type="submit"
            form={formId}
            hidden={readOnly}
            disabled={readOnly || saving || (touched && Object.keys(local).length > 0)}
          >
            {saving ? (
              <>
                <Spinner animation="border" size="sm" className="mr-2" />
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
          <p className="text-sm text-muted-foreground">
            {scope === 'NETWORK'
              ? "A network rule flags matching conversations in this network's captures, shown when you view them in this network. It's checked on each capture that joins; for captures already here, re-apply."
              : captureScope
                ? 'A capture rule flags matching conversations in this capture only, straight away, wherever the capture is viewed.'
                : 'A global rule flags every conversation it matches, in every capture analysed from now on.'}{' '}
            It fires when <strong>every</strong> field you fill in matches.
          </p>

          <div className="grid grid-cols-1 gap-2 md:grid-cols-12 mb-2">
            <div className="md:col-span-8">
              <Label htmlFor="rule-name">Name</Label>
              <Input
                id="rule-name"
                value={draft.name}
                onChange={e => update({ name: e.target.value }, ['name'])}
                aria-invalid={!!err('name')}
                placeholder="c2_beacon"
                disabled={saving || readOnly}
              />
              <p className="field-feedback mt-1 text-sm text-destructive">{err('name')}</p>
              <p className="mt-1 block text-xs text-muted-foreground">
                Shown on every conversation the rule matches.
              </p>
            </div>
            <div className="md:col-span-4">
              <Label htmlFor="rule-severity">Severity</Label>
              <NativeSelect
                id="rule-severity"
                value={draft.severity}
                onChange={e => update({ severity: e.target.value as Severity }, ['severity'])}
                aria-invalid={!!err('severity')}
                disabled={saving || readOnly}
              >
                <option value="low">Low</option>
                <option value="medium">Medium</option>
                <option value="high">High</option>
                <option value="critical">Critical</option>
              </NativeSelect>
            </div>
          </div>
          <div className="mb-2">
            <Label htmlFor="rule-description">Description</Label>
            <Textarea
              id="rule-description"
              rows={2}
              value={draft.description ?? ''}
              onChange={e => update({ description: e.target.value })}
              disabled={saving || readOnly}
            />
          </div>
          <Check
            type="switch"
            id="rule-enabled"
            className="mb-4"
            label="Enabled"
            checked={draft.enabled}
            onChange={e => update({ enabled: e.target.checked })}
            disabled={saving || readOnly}
          />

          <h6 className="mb-1">Match</h6>
          {err('match') && (
            <div className="text-destructive text-sm mb-1" data-testid="rule-match-error">
              {err('match')}
            </div>
          )}
          <div className="grid grid-cols-1 gap-2 md:grid-cols-12 mb-3">
            {MATCH_FIELDS.map(f => (
              <div key={f.key} className="md:col-span-6">
                <Label htmlFor={`rule-match-${f.key}`} className="text-sm mb-0">
                  {f.label}
                </Label>
                <Input
                  id={`rule-match-${f.key}`}
                  type={f.numeric ? 'number' : 'text'}
                  placeholder={f.placeholder}
                  value={draft.match[f.key] ?? ''}
                  onChange={e => setMatch(f.key, e.target.value, f.numeric)}
                  aria-invalid={!!err(`match.${f.key}`)}
                  disabled={saving || readOnly}
                  className="h-8 text-sm"
                />
                <p className="field-feedback mt-1 text-sm text-destructive">
                  {err(`match.${f.key}`)}
                </p>
              </div>
            ))}
          </div>

          <h6 className="mb-1">Payload</h6>
          <p className="text-sm text-muted-foreground mb-2">
            Look inside the packets' payloads: bytes or text they contain, or a regular expression.
          </p>
          {draft.payloadContains.map((p, i) => {
            const isHex = p.hex !== undefined && p.hex !== null;
            const key = `payloadContains[${i}]`;
            const msg = err(`${key}.hex`) ?? err(key);
            return (
              <div key={`pc-${i}`} className="flex flex-wrap gap-2 mb-1 items-start">
                <div className="basis-1/4 shrink-0">
                  <NativeSelect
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
                  </NativeSelect>
                </div>
                <div className="min-w-0 flex-1">
                  <Input
                    aria-label={`Payload pattern ${i + 1}`}
                    className={cn('h-8 text-sm', isHex ? 'font-mono' : undefined)}
                    value={(p.hex ?? p.ascii ?? '') as string}
                    onChange={e => {
                      const next = [...draft.payloadContains];
                      next[i] = isHex ? { hex: e.target.value } : { ascii: e.target.value };
                      update({ payloadContains: next }, [key]);
                    }}
                    aria-invalid={!!msg}
                    disabled={saving || readOnly}
                  />
                  <p className="field-feedback mt-1 text-sm text-destructive">{msg}</p>
                </div>
                <div className="shrink-0">
                  <Button
                    variant="outline"
                    size="sm"
                    aria-label={`Remove payload pattern ${i + 1}`}
                    onClick={() =>
                      update({ payloadContains: draft.payloadContains.filter((_, j) => j !== i) }, [
                        'payloadContains',
                      ])
                    }
                    disabled={saving || readOnly}
                    className="text-destructive"
                  >
                    <XIcon aria-hidden="true" />
                  </Button>
                </div>
              </div>
            );
          })}
          {draft.payloadRegex.map((p, i) => {
            const key = `payloadRegex[${i}].pattern`;
            return (
              <div key={`re-${i}`} className="flex flex-wrap gap-2 mb-1 items-start">
                <div className="basis-1/4 shrink-0 text-sm pt-1">Matches regex</div>
                <div className="min-w-0 flex-1">
                  <Input
                    className="h-8 text-sm font-mono"
                    aria-label={`Regex ${i + 1}`}
                    value={p.pattern}
                    onChange={e => {
                      const next = [...draft.payloadRegex];
                      next[i] = { ...p, pattern: e.target.value };
                      update({ payloadRegex: next }, [key]);
                    }}
                    aria-invalid={!!err(key)}
                    disabled={saving || readOnly}
                  />
                  <p className="field-feedback mt-1 text-sm text-destructive">{err(key)}</p>
                  <Check
                    id={`rule-regex-ci-${i}`}
                    className="text-sm"
                    label="Ignore case"
                    checked={p.caseInsensitive}
                    onChange={e => {
                      const next = [...draft.payloadRegex];
                      next[i] = { ...p, caseInsensitive: e.target.checked };
                      update({ payloadRegex: next });
                    }}
                    disabled={saving || readOnly}
                  />
                </div>
                <div className="shrink-0">
                  <Button
                    variant="outline"
                    size="sm"
                    aria-label={`Remove regex ${i + 1}`}
                    onClick={() =>
                      update({ payloadRegex: draft.payloadRegex.filter((_, j) => j !== i) }, [
                        'payloadRegex',
                      ])
                    }
                    disabled={saving || readOnly}
                    className="text-destructive"
                  >
                    <XIcon aria-hidden="true" />
                  </Button>
                </div>
              </div>
            );
          })}
          <div className="flex gap-2 mt-1 mb-2">
            <Button
              variant="outline"
              size="sm"
              onClick={() =>
                update({ payloadContains: [...draft.payloadContains, { ascii: '' }] }, ['match'])
              }
              disabled={saving || readOnly}
            >
              <PlusIcon aria-hidden="true" className="mr-1" />
              Bytes or text
            </Button>
            <Button
              variant="outline"
              size="sm"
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
              <PlusIcon aria-hidden="true" className="mr-1" />
              Regex
            </Button>
          </div>
          {payloadCount > 1 && (
            <Check
              id="rule-match-all"
              className="text-sm"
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

          {/* #358: name the protocol of what it matches. Network rules depend on the network
              being viewed, so they can't rename a capture's conversations. */}
          {!isNetworkRule && (
            <>
              <h6 className="mb-1 mt-4">Protocol name</h6>
              <p className="text-sm text-muted-foreground mb-2">
                Optional: name the protocol of the conversations this rule matches, for traffic nDPI
                doesn&apos;t know or names wrongly. The name replaces nDPI&apos;s application in the
                conversation list, filters and detail, and in stories and Monitor comparisons made
                from then on; nDPI&apos;s own is kept on the conversation. To name only what nDPI
                couldn&apos;t identify, add <strong>App: Unknown</strong> to the match. Switching
                the rule off puts nDPI&apos;s name back.
              </p>
              <Label htmlFor="rule-protocol-name" className="text-sm mb-0">
                Protocol name
              </Label>
              <Input
                id="rule-protocol-name"
                placeholder="e.g. AcmeTelemetry"
                maxLength={50}
                value={draft.protocolName ?? ''}
                onChange={e => update({ protocolName: e.target.value || null }, ['protocolName'])}
                aria-invalid={!!err('protocolName')}
                disabled={saving || readOnly}
                className="h-8 text-sm mb-2"
              />
            </>
          )}

          <h6 className="mb-1 mt-4">Classification hint</h6>
          <p className="text-sm text-muted-foreground mb-2">
            Optional: hosts this rule matches are probably a certain kind of device. It's a weighted
            vote in device classification, shown in the host's evidence, not an override: other
            signals add 5 to 35 each, and a label you set on a host still wins. The vote goes to the
            host that matched the rule's IP or CIDR, else the one on its port, else both ends.
          </p>
          <p className="text-sm text-muted-foreground mb-2" data-testid="rule-hint-timing">
            Global and capture rules vote (a network rule's hint doesn't). After a change,
            <strong> Re-apply</strong> re-scores captures already analysed: an automatic device type
            can change, and is listed in Re-apply's result; an analyst's label is never changed, but
            is marked stale if the evidence now points elsewhere.
          </p>
          <div className="grid grid-cols-1 gap-2 md:grid-cols-12 mb-2">
            <div className="md:col-span-8">
              <Label htmlFor="rule-device-type" className="text-sm mb-0">
                Device type
              </Label>
              <Input
                id="rule-device-type"
                list="rule-device-type-options"
                placeholder="e.g. IOT, or CCTV Camera"
                value={draft.deviceType ?? ''}
                onChange={e => update({ deviceType: e.target.value || null }, ['deviceType'])}
                aria-invalid={!!err('deviceType')}
                disabled={saving || readOnly}
                className="h-8 text-sm"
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
            </div>
            <div className="md:col-span-4">
              <Label htmlFor="rule-device-weight" className="text-sm mb-0">
                Weight
              </Label>
              <Input
                id="rule-device-weight"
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
                aria-invalid={!!err('deviceTypeWeight')}
                disabled={saving || readOnly || !draft.deviceType}
                className="h-8 text-sm"
              />
              <p className="field-feedback mt-1 text-sm text-destructive">
                {err('deviceTypeWeight')}
              </p>
            </div>
          </div>

          {/* ATT&CK (#1481): what its matches show, on the ATT&CK tab and in the conversation filter. */}
          {!isNetworkRule && (
            <>
              <Label className="text-sm font-semibold mb-0 mt-4">MITRE ATT&amp;CK</Label>
              <p className="text-sm text-muted-foreground mb-2">
                The tactic, and optionally the technique, a match shows. Its matches then tag that
                tactic on the ATT&amp;CK tab, as <em>Detection rule</em>, and the conversation
                filter finds them.
              </p>
              <div className="grid grid-cols-1 gap-2 md:grid-cols-12 mb-2">
                <div className="md:col-span-7">
                  <Label htmlFor="rule-attack-tactic" className="text-sm mb-0">
                    Tactic
                  </Label>
                  <NativeSelect
                    id="rule-attack-tactic"
                    size="sm"
                    value={draft.attackTacticId ?? ''}
                    onChange={e =>
                      update(
                        {
                          attackTacticId: e.target.value || null,
                          ...(e.target.value ? {} : { attackTechniqueId: null }),
                        },
                        ['attackTacticId', 'attackTechniqueId']
                      )
                    }
                    aria-invalid={!!err('attackTacticId')}
                    disabled={saving || readOnly}
                  >
                    <option value="">None</option>
                    {ATTACK_TACTICS.map(t => (
                      <option key={t.id} value={t.id}>
                        {t.id} {t.name}
                      </option>
                    ))}
                  </NativeSelect>
                  <p className="field-feedback mt-1 text-sm text-destructive">
                    {err('attackTacticId')}
                  </p>
                </div>
                <div className="md:col-span-5">
                  <Label htmlFor="rule-attack-technique" className="text-sm mb-0">
                    Technique
                  </Label>
                  <Input
                    id="rule-attack-technique"
                    placeholder="e.g. T1071"
                    value={draft.attackTechniqueId ?? ''}
                    onChange={e =>
                      update({ attackTechniqueId: e.target.value || null }, ['attackTechniqueId'])
                    }
                    aria-invalid={!!err('attackTechniqueId')}
                    disabled={saving || readOnly || !draft.attackTacticId}
                    className="h-8 text-sm"
                  />
                  <p className="field-feedback mt-1 text-sm text-destructive">
                    {err('attackTechniqueId')}
                  </p>
                </div>
              </div>
            </>
          )}
        </div>
      </form>
    </SideDrawer>
  );
}
