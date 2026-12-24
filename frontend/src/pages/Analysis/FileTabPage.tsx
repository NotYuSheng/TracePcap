import { formatDateTime } from '@/utils/formatters/time';

import { useEffect, useState } from 'react';
import { SideDrawer } from '@components/common/SideDrawer';
import { useNavigate, useOutletContext, useParams } from 'react-router-dom';
import { CaptureRulesCard } from '@/features/detectionRules/CaptureRulesCard';
import { RetentionCard } from '@/features/captureKeep/RetentionCard';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Check } from '@components/common/Check';
import { Alert } from '@components/common/Alert';
import { Spinner } from '@components/common/Spinner/Spinner';
import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';
import { CircleMinusIcon, RepeatIcon } from 'lucide-react';
import { Icon } from '@components/common/Icon';

/** Mirrors FileMetadataDto (the fields this tab shows). */
interface FileVersion {
  fileId: string;
  fileName: string;
  fileSize?: number;
  /** The file API sends LocalDateTime as an array; parseDateTime reads either form. */
  uploadedAt?: string | number[];
  status: string;
  packetCount?: number | null;
  enableNdpi: boolean;
  enableSuricata: boolean;
  enableFileExtraction: boolean;
  derivedFrom?: string | null;
  version: boolean;
}

const OPTIONS: {
  key: 'enableSuricata' | 'enableFileExtraction';
  label: string;
  help: string;
}[] = [
  // nDPI and tshark always run (docs ADR 0001).
  {
    key: 'enableSuricata',
    label: 'IDS alerts (Suricata)',
    help: 'Matches the Emerging Threats ruleset; the slowest step.',
  },
  {
    key: 'enableFileExtraction',
    label: 'File extraction',
    help: 'Carves files transferred in the traffic.',
  },
];

function apiMessage(err: unknown): string | null {
  return (err as { response?: { data?: { message?: string } } })?.response?.data?.message ?? null;
}

/**
 * The capture itself (#915 phase 3): how it was analysed, its versions, and re-analysing it with
 * other options, which makes a new version and keeps this one.
 */
export function FileTabPage() {
  const { fileId } = useParams<{ fileId: string }>();
  const navigate = useNavigate();
  const outlet = useOutletContext<{ refreshSummary?: () => void } | undefined>();
  const [versions, setVersions] = useState<FileVersion[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [show, setShow] = useState(false);
  const [opts, setOpts] = useState({
    enableNdpi: true,
    enableSuricata: true,
    enableFileExtraction: true,
  });
  const [busy, setBusy] = useState(false);
  const [submitError, setSubmitError] = useState<string | null>(null);

  useEffect(() => {
    if (!fileId) return;
    apiClient
      .get<FileVersion[]>(API_ENDPOINTS.FILE_VERSIONS(fileId))
      .then(r => setVersions(r.data))
      .catch(() => setError("Couldn't load this capture's details."));
  }, [fileId]);

  if (error) return <Alert variant="danger">{error}</Alert>;
  if (!versions) {
    return (
      <div className="text-muted-foreground text-sm py-4">
        <Spinner animation="border" size="sm" className="mr-2" />
        Loading…
      </div>
    );
  }
  const current = versions.find(v => v.fileId === fileId);
  if (!current) return <Alert variant="danger">Couldn't find this capture.</Alert>;
  const original = versions.find(v => !v.version);

  const openModal = () => {
    setOpts({
      enableNdpi: true, // always runs (ADR 0001)
      enableSuricata: current.enableSuricata,
      enableFileExtraction: current.enableFileExtraction,
    });
    setSubmitError(null);
    setShow(true);
  };

  const reanalyse = async () => {
    setBusy(true);
    setSubmitError(null);
    try {
      const r = await apiClient.post<{ fileId: string }>(
        API_ENDPOINTS.FILE_REANALYSES(current.fileId),
        opts
      );
      setShow(false);
      navigate(`/analysis/${r.data.fileId}`);
    } catch (e) {
      setSubmitError(apiMessage(e) ?? "Couldn't start the re-analysis.");
    } finally {
      setBusy(false);
    }
  };

  // A capture analysed without nDPI gets it on re-analysis, so that's never "the same options".
  const unchanged = current.enableNdpi && OPTIONS.every(o => opts[o.key] === current[o.key]);

  return (
    <div data-testid="file-tab">
      {/* This capture's own detection rules (#925 phase 3), beside the rules picker and the report. */}
      <div className="mb-6">
        <CaptureRulesCard fileId={fileId!} onChanged={() => outlet?.refreshSummary?.()} />
      </div>
      <RetentionCard fileId={fileId!} />
      {current.version && (
        <Alert variant="info" className="py-2 text-sm">
          This is a re-analysis
          {original ? (
            <>
              {' '}
              of{' '}
              <a
                href={`/analysis/${original.fileId}`}
                onClick={e => {
                  e.preventDefault();
                  navigate(`/analysis/${original.fileId}`);
                }}
              >
                the original upload
              </a>
            </>
          ) : (
            <> (its original upload has since been deleted)</>
          )}
          , with different analysis options.
        </Alert>
      )}

      <Card className="mb-6">
        <CardContent>
          <div className="flex items-start mb-2">
            <h5 className="mb-0 mr-auto">How this capture was analysed</h5>
            <Button
              size="sm"
              onClick={openModal}
              disabled={current.status !== 'completed' && current.status !== 'failed'}
            >
              <RepeatIcon aria-hidden="true" className="mr-1" />
              Re-analyse with other options
            </Button>
          </div>
          <ul className="list-none pl-0 mb-0 text-sm">
            {OPTIONS.map(o => (
              <li key={o.key} className="py-1">
                <Icon
                  name={
                    current[o.key]
                      ? 'bi-check-circle-fill text-success'
                      : 'bi-dash-circle text-muted'
                  }
                  aria-hidden="true"
                  className="mr-2"
                />
                {o.label}: <strong>{current[o.key] ? 'on' : 'off'}</strong>
              </li>
            ))}
            {!current.enableNdpi && (
              // Analysed before nDPI always ran (ADR 0001); a re-analysis adds it.
              <li className="py-1" data-testid="ndpi-skipped">
                <CircleMinusIcon aria-hidden="true" className="text-muted-foreground mr-2" />
                Application detection (nDPI): <strong>off</strong>
              </li>
            )}
          </ul>
          <p className="text-sm text-muted-foreground mt-2 mb-0">
            {current.fileName}
            {current.packetCount != null && <> · {current.packetCount.toLocaleString()} packets</>}
            {current.uploadedAt && <> · analysed {formatDateTime(current.uploadedAt)}</>}
          </p>
        </CardContent>
      </Card>

      {versions.length > 1 && (
        <Card>
          <CardContent>
            <h5 className="mb-2">Versions</h5>
            <table className="data-table data-table-sm text-sm align-middle mb-0">
              <thead>
                <tr>
                  <th scope="col">Analysed</th>
                  <th scope="col">Options</th>
                  <th scope="col">Status</th>
                  <th scope="col" />
                </tr>
              </thead>
              <tbody>
                {versions.map(v => (
                  <tr key={v.fileId} className={v.fileId === fileId ? 'bg-muted' : undefined}>
                    <td>
                      {v.uploadedAt ? formatDateTime(v.uploadedAt) : '—'}
                      <div className="text-muted-foreground">
                        {v.version ? 'Re-analysis' : 'Original upload'}
                      </div>
                    </td>
                    <td>
                      {[
                        ...OPTIONS.filter(o => v[o.key]).map(o => o.label.split(' (')[0]),
                        ...(v.enableNdpi ? [] : ['no application detection']),
                      ].join(', ') || 'none'}
                    </td>
                    <td>{v.status}</td>
                    <td className="text-right">
                      {v.fileId === fileId ? (
                        <span className="text-muted-foreground">viewing</span>
                      ) : (
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() => navigate(`/analysis/${v.fileId}`)}
                        >
                          Open
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </CardContent>
        </Card>
      )}

      <SideDrawer
        show={show}
        onHide={() => !busy && setShow(false)}
        title="Re-analyse with other options"
        titleId="reanalyse-title"
        footer={
          <>
            <Button variant="secondary" onClick={() => setShow(false)} disabled={busy}>
              Cancel
            </Button>
            <Button onClick={reanalyse} disabled={busy}>
              {busy ? (
                <Spinner animation="border" size="sm" />
              ) : unchanged ? (
                'Re-analyse with the same options'
              ) : (
                'Re-analyse'
              )}
            </Button>
          </>
        }
      >
        <p className="text-sm text-muted-foreground">
          This makes a new version of the capture, analysed with these options. This analysis is
          kept, along with its labels and notes; the capture's own detection rules are copied to the
          new version.
        </p>
        {!current.enableNdpi && (
          <p className="text-sm text-muted-foreground" data-testid="ndpi-added-note">
            This capture was analysed without application detection. The new version adds it: nDPI
            and tshark enrichment now always run.
          </p>
        )}
        {submitError && (
          <Alert variant="danger" className="py-2 text-sm">
            {submitError}
          </Alert>
        )}
        {OPTIONS.map(o => (
          <Check
            key={o.key}
            type="switch"
            id={`reanalyse-${o.key}`}
            className="mb-2"
            label={
              <>
                {o.label}
                <div className="text-sm text-muted-foreground">{o.help}</div>
              </>
            }
            checked={opts[o.key]}
            onChange={e => setOpts(p => ({ ...p, [o.key]: e.target.checked }))}
            disabled={busy}
          />
        ))}
      </SideDrawer>
    </div>
  );
}
