import { Fragment, useEffect, useState } from 'react';
import { Button } from '@/components/ui/button';
import { SideDrawer } from '@components/common/SideDrawer';
import { Alert } from '@components/common/Alert';
import { Spinner } from '@components/common/Spinner/Spinner';
import {
  getRenderedView,
  type ExtractedFile,
  type RenderedView,
} from '@/features/extractedFiles/services/extractedFilesService';
import { errorMessage } from '@/features/detectionRules/detectionRulesService';
import { formatBytes, plural } from '@/utils/formatters';

interface Props {
  fileId: string;
  file: ExtractedFile | null;
  onHide: () => void;
}

/**
 * A captured web page or email as it was shown (#1490). The backend sends it sanitised and
 * self-contained; it's shown in a frame with every sandbox restriction on (no scripts, no forms, no
 * navigation, its own opaque origin) under a policy that loads nothing from anywhere.
 */
export function RenderedViewDrawer({ fileId, file, onHide }: Props) {
  // What the last request answered, and for which file: loading is "the answer is for another".
  const [answer, setAnswer] = useState<{
    forId: string;
    view?: RenderedView;
    error?: string;
  } | null>(null);
  const [showMissing, setShowMissing] = useState<string | null>(null);

  useEffect(() => {
    if (!file) return;
    let alive = true;
    getRenderedView(fileId, file.id)
      .then(v => alive && setAnswer({ forId: file.id, view: v }))
      .catch(
        e =>
          alive && setAnswer({ forId: file.id, error: errorMessage(e, 'Couldn’t show this file') })
      );
    return () => {
      alive = false;
    };
  }, [fileId, file]);

  const current = file && answer?.forId === file.id ? answer : null;
  const loading = !!file && !current;
  const view = current?.view ?? null;
  const error = current?.error ?? null;
  const missingShown = !!view && showMissing === view.extractionId;

  return (
    <SideDrawer
      show={!!file}
      onHide={onHide}
      title={view?.kind === 'email' ? 'Email as shown' : 'Page as shown'}
      titleId="rendered-view-title"
      wide
      footer={
        <Button variant="secondary" onClick={onHide}>
          Close
        </Button>
      }
    >
      {loading && <Spinner animation="border" size="sm" />}
      {error && (
        <Alert variant="danger" className="py-2">
          {error}
        </Alert>
      )}
      {view && (
        <>
          <p className="small text-muted mb-2">
            Rebuilt from this capture. Nothing in it runs, its links go nowhere, and nothing is
            loaded from outside; viewing it is written to the audit log.
          </p>
          {view.kind === 'page' && view.sourceUrl && (
            <div className="small mb-2 text-break font-monospace" data-testid="rendered-url">
              {view.sourceUrl}
            </div>
          )}
          {view.kind === 'email' && (
            <dl className="row small mb-2" data-testid="rendered-headers">
              {view.headers.map((h, i) => (
                <Fragment key={`${h.name}-${i}`}>
                  <dt className="col-3 col-md-2 text-muted fw-normal">{h.name}</dt>
                  <dd className="col-9 col-md-10 mb-1 text-break">{h.value}</dd>
                </Fragment>
              ))}
            </dl>
          )}
          <iframe
            title={view.title ?? 'Captured content'}
            sandbox=""
            referrerPolicy="no-referrer"
            srcDoc={view.html}
            className="w-100 border rounded bg-white"
            style={{ height: '60vh' }}
            data-testid="rendered-frame"
          />
          <div className="small text-muted mt-2">
            {view.inlined > 0 && <>{plural(view.inlined, 'resource')} from this capture shown. </>}
            {view.missing.length > 0 && (
              <>
                {plural(view.missing.length, 'resource')} not in the capture, left out.{' '}
                <button
                  type="button"
                  className="btn btn-link btn-sm p-0 align-baseline"
                  onClick={() => setShowMissing(missingShown ? null : view.extractionId)}
                  aria-expanded={missingShown}
                >
                  {missingShown ? 'Hide' : 'Show'} them
                </button>
              </>
            )}
          </div>
          {missingShown && (
            <ul className="small font-monospace text-break mt-1" data-testid="rendered-missing">
              {view.missing.map(m => (
                <li key={m}>{m}</li>
              ))}
            </ul>
          )}
          {view.attachments.length > 0 && (
            <>
              <h3 className="h6 mt-3">Attachments</h3>
              <ul className="list-unstyled small" data-testid="rendered-attachments">
                {view.attachments.map((a, i) => (
                  <li key={`${a.name}-${i}`} className="mb-1">
                    <i className="bi bi-paperclip me-1" aria-hidden="true" />
                    {a.name}
                    <span className="text-muted">
                      {a.mimeType ? ` · ${a.mimeType}` : ''}
                      {a.size != null ? ` · ${formatBytes(a.size)}` : ''}
                      {a.extractionId ? ' · in the files list' : ' · not extracted'}
                    </span>
                  </li>
                ))}
              </ul>
            </>
          )}
        </>
      )}
    </SideDrawer>
  );
}
