import { useCallback, useEffect, useState } from 'react';
import { Button, buttonVariants } from '@/components/ui/button';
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
import { cn } from '@/lib/utils';
import {
  ClipboardIcon,
  DownloadIcon,
  FileSpreadsheetIcon,
  KeyRoundIcon,
  Trash2Icon,
} from 'lucide-react';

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
                <Spinner animation="border" size="sm" className="mr-2" />
                Starting…
              </>
            ) : (
              'Start export'
            )}
          </Button>
        </>
      }
    >
      <p className="text-sm text-muted-foreground">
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
        <Alert variant="info" className="py-2 text-sm" data-testid="anonymised-key">
          <div className="font-semibold mb-1">This export’s key, shown once</div>
          <code className="block break-words mb-2">{newKey}</code>
          Give it again to anonymise another capture the same way, so the two line up.{' '}
          <Button variant="outline" size="sm" onClick={() => void copyKey()}>
            <ClipboardIcon aria-hidden="true" className="mr-1" />
            {copied ? 'Copied' : 'Copy key'}
          </Button>
        </Alert>
      )}

      <form id="anonymised-export-form" onSubmit={e => void submit(e)} className="mb-6">
        {filtered && (
          <div className="mb-4" data-testid="anonymised-scope">
            <div className="font-semibold mb-1">Export</div>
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
            {errors.filterQuery && (
              <div className="text-sm text-destructive">{errors.filterQuery}</div>
            )}
          </div>
        )}
        <div className="mb-4">
          <div className="font-semibold mb-1">Keep payloads for</div>
          {PROTOCOLS.map(p => (
            <Check
              key={p.key}
              id={`anon-keep-${p.key}`}
              type="checkbox"
              checked={keepPayload.includes(p.key)}
              onChange={() => toggle(p.key)}
              label={
                <>
                  {p.label} <span className="text-sm text-muted-foreground block">{p.note}</span>
                </>
              }
            />
          ))}
          {errors.keepPayload && (
            <div className="text-sm text-destructive">{errors.keepPayload}</div>
          )}
          <div className="text-sm text-muted-foreground mt-1">
            Every other payload is cut after its headers.
          </div>
        </div>
        <Check
          id="anon-keep-vendor"
          type="checkbox"
          className="mb-4"
          checked={keepVendorPrefix}
          onChange={e => setKeepVendorPrefix(e.target.checked)}
          label={
            <>
              Keep MAC vendor prefixes{' '}
              <span className="text-sm text-muted-foreground block">
                The recipient sees each device’s maker (the first half of its MAC), not the device.
              </span>
            </>
          }
        />
        <div>
          <Label htmlFor="anon-key" className="font-semibold">
            Reuse a key <span className="font-normal text-muted-foreground">(optional)</span>
          </Label>
          <Input
            id="anon-key"
            value={key}
            onChange={e => setKey(e.target.value)}
            placeholder="64 hex characters, from an earlier export"
            aria-invalid={!!errors.key}
            className="font-mono"
          />
          <p className="field-feedback mt-1 text-sm text-destructive">{errors.key}</p>
        </div>
      </form>

      <h3 className="h6">Exports of this capture</h3>
      {exports.length === 0 ? (
        <p className="text-sm text-muted-foreground">None yet.</p>
      ) : (
        <ul className="list-none pl-0" data-testid="anonymised-exports">
          {exports.map(e => (
            <li key={e.id} className="border rounded p-2 mb-2 text-sm">
              <div className="flex items-center gap-2 flex-wrap">
                <Badge variant={STATUS_VARIANT[e.status]}>{e.status.toLowerCase()}</Badge>
                <span>{formatDateTime(e.createdAt)}</span>
                {e.createdBy && <span className="text-muted-foreground">by {e.createdBy}</span>}
                <span className="text-muted-foreground">
                  · {e.filterQuery ? 'filtered conversations' : 'whole capture'},{' '}
                  {e.keepPayload.length
                    ? `kept ${e.keepPayload.map(k => k.toUpperCase()).join(', ')} payloads`
                    : 'all payloads cut'}
                  {e.keepVendorPrefix ? ', vendor prefixes kept' : ''}
                </span>
              </div>
              {e.status === 'DONE' && (
                <div className="mt-1 text-muted-foreground">
                  {formatNumber(e.packetCount ?? 0)} packets ·{' '}
                  {plural(e.addressCount ?? 0, 'address', 'addresses')} ·{' '}
                  {plural(e.macCount ?? 0, 'MAC')}
                  {e.nameCount ? ` · ${plural(e.nameCount, 'name label')}` : ''} replaced
                </div>
              )}
              {e.error && <div className="mt-1 text-destructive">{e.error}</div>}
              <div className="flex gap-2 mt-2">
                {e.status === 'DONE' && (
                  <>
                    <a
                      className={cn(buttonVariants({ variant: 'outline', size: 'sm' }))}
                      href={anonymisedExportService.downloadUrl(e.id)}
                    >
                      <DownloadIcon aria-hidden="true" className="mr-1" />
                      Download pcap
                    </a>
                    <a
                      className={cn(buttonVariants({ variant: 'outline', size: 'sm' }))}
                      href={anonymisedExportService.conversationsUrl(e.id)}
                    >
                      <FileSpreadsheetIcon aria-hidden="true" className="mr-1" />
                      Conversations (CSV)
                    </a>
                    <a
                      className={cn(buttonVariants({ variant: 'outline', size: 'sm' }))}
                      href={anonymisedExportService.mappingUrl(e.id)}
                    >
                      <KeyRoundIcon aria-hidden="true" className="mr-1" />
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
                    <Trash2Icon aria-hidden="true" />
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
