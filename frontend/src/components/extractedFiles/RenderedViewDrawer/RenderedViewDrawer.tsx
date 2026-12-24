import { Fragment, useEffect, useState } from 'react';
import { Button, buttonVariants } from '@/components/ui/button';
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
import { cn } from '@/lib/utils';
import { PaperclipIcon } from 'lucide-react';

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
          <p className="text-sm text-muted-foreground mb-2">
            Rebuilt from this capture. Nothing in it runs, its links go nowhere, and nothing is
            loaded from outside; viewing it is written to the audit log.
          </p>
          {view.kind === 'page' && view.sourceUrl && (
            <div className="text-sm mb-2 break-words font-mono" data-testid="rendered-url">
              {view.sourceUrl}
            </div>
          )}
          {view.kind === 'email' && (
            <dl className="grid grid-cols-12 gap-x-6 text-sm mb-2" data-testid="rendered-headers">
              {view.headers.map((h, i) => (
                <Fragment key={`${h.name}-${i}`}>
                  <dt className="col-span-3 md:col-span-2 text-muted-foreground font-normal">
                    {h.name}
                  </dt>
                  <dd className="col-span-9 md:col-span-10 mb-1 break-words">{h.value}</dd>
                </Fragment>
              ))}
            </dl>
          )}
          <iframe
            title={view.title ?? 'Captured content'}
            sandbox=""
            referrerPolicy="no-referrer"
            srcDoc={view.html}
            className="w-full border rounded bg-background"
            style={{ height: '60vh' }}
            data-testid="rendered-frame"
          />
          <div className="text-sm text-muted-foreground mt-2">
            {view.inlined > 0 && <>{plural(view.inlined, 'resource')} from this capture shown. </>}
            {view.missing.length > 0 && (
              <>
                {plural(view.missing.length, 'resource')} not in the capture, left out.{' '}
                <button
                  type="button"
                  className={cn(
                    buttonVariants({ variant: 'link', size: 'sm' }),
                    'p-0 align-baseline'
                  )}
                  onClick={() => setShowMissing(missingShown ? null : view.extractionId)}
                  aria-expanded={missingShown}
                >
                  {missingShown ? 'Hide' : 'Show'} them
                </button>
              </>
            )}
          </div>
          {missingShown && (
            <ul className="text-sm font-mono break-words mt-1" data-testid="rendered-missing">
              {view.missing.map(m => (
                <li key={m}>{m}</li>
              ))}
            </ul>
          )}
          {view.attachments.length > 0 && (
            <>
              <h3 className="h6 mt-4">Attachments</h3>
              <ul className="list-none pl-0 text-sm" data-testid="rendered-attachments">
                {view.attachments.map((a, i) => (
                  <li key={`${a.name}-${i}`} className="mb-1">
                    <PaperclipIcon aria-hidden="true" className="mr-1" />
                    {a.name}
                    <span className="text-muted-foreground">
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
