import { useCallback, useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { Badge, type BadgeVariant } from '@/components/ui/badge';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { Check } from '@components/common/Check';
import { SideDrawer } from '@components/common/SideDrawer';
import { Alert } from '@components/common/Alert';
import { Spinner } from '@components/common/Spinner/Spinner';
import {
  anonymisedExportService,
  type AnonymisedExport,
} from '@/features/anonymisedExport/anonymisedExportService';
import { errorMessage, fieldErrors } from '@/features/detectionRules/detectionRulesService';
import { formatDateTime } from '@/utils/formatters/time';
import { formatNumber, plural } from '@/utils/formatters';

interface Props {
  fileId: string;
  show: boolean;
  onHide: () => void;
  /** The conversations page's filters as a query string; empty when nothing is filtered. */
  filterQuery?: string;
  /** How many conversations those filters match. */
  shownCount?: number;
}

const PROTOCOLS: { key: string; label: string; note: string }[] = [
  {
    key: 'dns',
    label: 'DNS',
    note: 'Names are hashed label by label (the top-level domain stays); answers’ addresses are replaced.',
  },
  {
    key: 'http',
    label: 'Web (HTTP)',
    note: 'The Host header is hashed. Paths, cookies and bodies stay as they were: check before you send it.',
  },
];

const STATUS_VARIANT: Record<AnonymisedExport['status'], BadgeVariant> = {
  PENDING: 'secondary',
  RUNNING: 'info',
  DONE: 'success',
  FAILED: 'danger',
};

/**
 * Anonymised export (#1485): a copy of the capture safe to hand to a vendor, a CERT or another
 * team. Addresses are replaced keeping their subnets, MACs replaced, payloads cut; the mapping that
 * re-identifies it stays here.
 */
export function AnonymisedExportDrawer({
  fileId,
  show,
  onHide,
  filterQuery = '',
  shownCount,
}: Props) {
  const [exports, setExports] = useState<AnonymisedExport[]>([]);
  const [keepVendorPrefix, setKeepVendorPrefix] = useState(false);
  const [keepPayload, setKeepPayload] = useState<string[]>([]);
  const [key, setKey] = useState('');
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [newKey, setNewKey] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  // What the page shows, when it's filtered: sharing usually means sharing that part.
  const [wholeCapture, setWholeCapture] = useState(false);
  const filtered = filterQuery.length > 0;

  const load = useCallback(async () => {
    try {
      setExports(await anonymisedExportService.list(fileId));
    } catch (e) {
      setError(errorMessage(e, 'Couldn’t load the exports'));
    }
  }, [fileId]);

  useEffect(() => {
    if (show) void load();
  }, [show, load]);

  // While one is being made, check on it.
  const working = exports.some(e => e.status === 'PENDING' || e.status === 'RUNNING');
  useEffect(() => {
    if (!show || !working) return;
    const t = window.setInterval(() => void load(), 2000);
    return () => window.clearInterval(t);
  }, [show, working, load]);

  const submit = async (ev: React.FormEvent) => {
    ev.preventDefault();
    setSaving(true);
    setError(null);
    setErrors({});
    setCopied(false);
    try {
      const made = await anonymisedExportService.create(fileId, {
        keepVendorPrefix,
        keepPayload,
        key: key.trim() || undefined,
        filterQuery: filtered && !wholeCapture ? filterQuery : undefined,
      });
      setNewKey(made.key ?? null);
      setKey('');
      await load();
    } catch (e) {
      const fields = fieldErrors(e);
      if (fields) setErrors(fields);
      else setError(errorMessage(e, 'Couldn’t start the export'));
    } finally {
      setSaving(false);
    }
  };

  const remove = async (id: string) => {
    try {
      await anonymisedExportService.remove(id);
      await load();
    } catch (e) {
      setError(errorMessage(e, 'Couldn’t delete the export'));
    }
  };

  const copyKey = async () => {
    if (!newKey) return;
    try {
      await navigator.clipboard.writeText(newKey);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  };

  const toggle = (protocol: string) =>
    setKeepPayload(p => (p.includes(protocol) ? p.filter(x => x !== protocol) : [...p, protocol]));

  return (
    <SideDrawer
      show={show}
      onHide={onHide}
      title="Anonymised export"
      titleId="anonymised-export-title"
      wide
      footer={
        <>
          <Button variant="secondary" onClick={onHide}>
            Close
          </Button>
          <Button type="submit" form="anonymised-export-form" disabled={saving}>
            {saving ? (
              <>
                <Spinner animation="border" size="sm" className="me-2" />
                Starting…
              </>
            ) : (
              'Start export'
            )}
          </Button>
        </>
      }
    >
      <p className="small text-muted">
        A copy of the whole capture to share outside: every address is replaced (addresses in one
        subnet stay in one subnet), every MAC replaced, and every payload cut after its headers.
        What each value became stays here, so you can trace back what the recipient refers to.
      </p>
      {error && (
        <Alert variant="danger" className="py-2">
          {error}
        </Alert>
      )}
      {newKey && (
        <Alert variant="info" className="py-2 small" data-testid="anonymised-key">
          <div className="fw-semibold mb-1">This export’s key, shown once</div>
          <code className="d-block text-break mb-2">{newKey}</code>
          Give it again to anonymise another capture the same way, so the two line up.{' '}
          <Button variant="outline" size="sm" onClick={() => void copyKey()}>
            <i className="bi bi-clipboard me-1" aria-hidden="true" />
            {copied ? 'Copied' : 'Copy key'}
          </Button>
        </Alert>
      )}

      <form id="anonymised-export-form" onSubmit={e => void submit(e)} className="mb-4">
        {filtered && (
          <div className="mb-3" data-testid="anonymised-scope">
            <div className="fw-semibold mb-1">Export</div>
            <Check
              type="radio"
              id="anon-scope-shown"
              name="anon-scope"
              checked={!wholeCapture}
              onChange={() => setWholeCapture(false)}
              label={
                shownCount != null
                  ? `What this page shows (${plural(shownCount, 'conversation')})`
                  : 'What this page shows'
              }
            />
            <Check
              type="radio"
              id="anon-scope-all"
              name="anon-scope"
              checked={wholeCapture}
              onChange={() => setWholeCapture(true)}
              label="The whole capture"
            />
            {errors.filterQuery && <div className="small text-danger">{errors.filterQuery}</div>}
          </div>
        )}
        <div className="mb-3">
          <div className="fw-semibold mb-1">Keep payloads for</div>
          {PROTOCOLS.map(p => (
            <Check
              key={p.key}
              id={`anon-keep-${p.key}`}
              type="checkbox"
              checked={keepPayload.includes(p.key)}
              onChange={() => toggle(p.key)}
              label={
                <>
                  {p.label} <span className="small text-muted d-block">{p.note}</span>
                </>
              }
            />
          ))}
          {errors.keepPayload && <div className="small text-danger">{errors.keepPayload}</div>}
          <div className="small text-muted mt-1">Every other payload is cut after its headers.</div>
        </div>
        <Check
          id="anon-keep-vendor"
          type="checkbox"
          className="mb-3"
          checked={keepVendorPrefix}
          onChange={e => setKeepVendorPrefix(e.target.checked)}
          label={
            <>
              Keep MAC vendor prefixes{' '}
              <span className="small text-muted d-block">
                The recipient sees each device’s maker (the first half of its MAC), not the device.
              </span>
            </>
          }
        />
        <div>
          <Label htmlFor="anon-key" className="fw-semibold">
            Reuse a key <span className="fw-normal text-muted">(optional)</span>
          </Label>
          <Input
            id="anon-key"
            value={key}
            onChange={e => setKey(e.target.value)}
            placeholder="64 hex characters, from an earlier export"
            aria-invalid={!!errors.key}
            className="font-monospace"
          />
          <p className="field-feedback mt-1 text-sm text-destructive">{errors.key}</p>
        </div>
      </form>

      <h3 className="h6">Exports of this capture</h3>
      {exports.length === 0 ? (
        <p className="small text-muted">None yet.</p>
      ) : (
        <ul className="list-unstyled" data-testid="anonymised-exports">
          {exports.map(e => (
            <li key={e.id} className="border rounded p-2 mb-2 small">
              <div className="d-flex align-items-center gap-2 flex-wrap">
                <Badge variant={STATUS_VARIANT[e.status]}>{e.status.toLowerCase()}</Badge>
                <span>{formatDateTime(e.createdAt)}</span>
                {e.createdBy && <span className="text-muted">by {e.createdBy}</span>}
                <span className="text-muted">
                  · {e.filterQuery ? 'filtered conversations' : 'whole capture'},{' '}
                  {e.keepPayload.length
                    ? `kept ${e.keepPayload.map(k => k.toUpperCase()).join(', ')} payloads`
                    : 'all payloads cut'}
                  {e.keepVendorPrefix ? ', vendor prefixes kept' : ''}
                </span>
              </div>
              {e.status === 'DONE' && (
                <div className="mt-1 text-muted">
                  {formatNumber(e.packetCount ?? 0)} packets ·{' '}
                  {plural(e.addressCount ?? 0, 'address', 'addresses')} ·{' '}
                  {plural(e.macCount ?? 0, 'MAC')}
                  {e.nameCount ? ` · ${plural(e.nameCount, 'name label')}` : ''} replaced
                </div>
              )}
              {e.error && <div className="mt-1 text-danger">{e.error}</div>}
              <div className="d-flex gap-2 mt-2">
                {e.status === 'DONE' && (
                  <>
                    <a
                      className="btn btn-sm btn-outline-primary"
                      href={anonymisedExportService.downloadUrl(e.id)}
                    >
                      <i className="bi bi-download me-1" aria-hidden="true" />
                      Download pcap
                    </a>
                    <a
                      className="btn btn-sm btn-outline-primary"
                      href={anonymisedExportService.conversationsUrl(e.id)}
                    >
                      <i className="bi bi-filetype-csv me-1" aria-hidden="true" />
                      Conversations (CSV)
                    </a>
                    <a
                      className="btn btn-sm btn-outline-secondary"
                      href={anonymisedExportService.mappingUrl(e.id)}
                    >
                      <i className="bi bi-key me-1" aria-hidden="true" />
                      Mapping (keep it here)
                    </a>
                  </>
                )}
                {(e.status === 'DONE' || e.status === 'FAILED') && (
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => void remove(e.id)}
                    aria-label="Delete this export"
                    className="text-destructive"
                  >
                    <i className="bi bi-trash" aria-hidden="true" />
                  </Button>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}
    </SideDrawer>
  );
}
