import { useEffect, useState } from 'react';
import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';
import { formatBytes, formatDuration } from '@/utils/formatters';
import { CpuIcon, FileCodeIcon, TimerIcon } from 'lucide-react';

interface FileMetadata {
  fileName: string;
  fileSize: number;
  // Backend stage-weighted estimate: accounts for which analysis stages this file will run
  // (nDPI / Suricata / file extraction), not just its size. Null when size is unknown.
  estimatedAnalysisSeconds: number | null;
  enableNdpi: boolean;
  enableSuricata: boolean;
  enableFileExtraction: boolean;
}

// Live, backend-reported stage progress (GET /analysis/{id}/progress). `percent` is the weighted
// fraction of work completed before the current stage — it holds steady while an opaque external
// stage (Suricata, nDPI, file extraction) runs, so we animate the bar rather than fake movement.
interface AnalysisProgress {
  stageIndex: number;
  totalStages: number;
  stage: string;
  percent: number;
}

interface Props {
  fileId: string;
}

// Fallback only, used before the first progress report arrives / if progress isn't tracked:
// ~0.5 s/MB (all stages on).
const SECONDS_PER_MB = 0.5;
const MIN_ESTIMATE_S = 10;

/** A running clock that changes every second ("45s", "2m 30s"); a one-unit span ("3 min") would sit still for a minute. */
const tick = (seconds: number) => (seconds > 0 ? formatDuration(Math.round(seconds) * 1000) : '0s');

export const AnalysisLoadingView = ({ fileId }: Props) => {
  const [fileMeta, setFileMeta] = useState<FileMetadata | null>(null);
  const [elapsed, setElapsed] = useState(0);
  const [progress, setProgress] = useState<AnalysisProgress | null>(null);

  // Fetch file metadata
  useEffect(() => {
    apiClient
      .get(API_ENDPOINTS.FILE_METADATA(fileId))
      .then(res => {
        const d = res.data;
        setFileMeta({
          fileName: d.fileName,
          fileSize: d.fileSize,
          estimatedAnalysisSeconds: d.estimatedAnalysisSeconds ?? null,
          enableNdpi: d.enableNdpi,
          enableSuricata: d.enableSuricata,
          enableFileExtraction: d.enableFileExtraction,
        });
      })
      .catch(() => {
        // ignore — we'll render without file details
      });
  }, [fileId]);

  // Running elapsed timer
  useEffect(() => {
    const start = Date.now();
    const id = setInterval(() => {
      setElapsed(Math.floor((Date.now() - start) / 1000));
    }, 1000);
    return () => clearInterval(id);
  }, []);

  // Poll live backend progress. 204 = nothing tracked (not started / already finishing / dropped on
  // a restart); we keep the last known value on 204 so the bar doesn't flash back to the fallback in
  // the brief window between the pipeline clearing progress and the summary poll flipping to 200.
  useEffect(() => {
    let cancelled = false;
    const poll = () => {
      apiClient
        .get(API_ENDPOINTS.ANALYSIS_PROGRESS(fileId), {
          validateStatus: s => s === 200 || s === 204,
        })
        .then(res => {
          if (cancelled) return;
          if (res.status === 200 && res.data && typeof res.data.percent === 'number') {
            setProgress(res.data);
          }
        })
        .catch(() => {
          // transient error — keep last known progress
        });
    };
    poll();
    const id = setInterval(poll, 2000);
    return () => {
      cancelled = true;
      clearInterval(id);
    };
  }, [fileId]);

  // Prefer the backend's stage-weighted estimate; fall back to the size-only heuristic.
  const estimatedSeconds = fileMeta
    ? (fileMeta.estimatedAnalysisSeconds ??
      Math.max(MIN_ESTIMATE_S, (fileMeta.fileSize / 1024 / 1024) * SECONDS_PER_MB))
    : null;

  const enabledStages: string[] = [];
  // Everything that runs: nDPI and tshark always do (ADR 0001); the rest are the upload's choices.
  if (fileMeta) enabledStages.push('nDPI', 'tshark');
  if (fileMeta?.enableSuricata) enabledStages.push('Suricata');
  if (fileMeta?.enableFileExtraction) enabledStages.push('file extraction');

  // Bar position: prefer real backend stage progress. It advances on true milestones and holds
  // between them (the striped animation conveys ongoing work). Before the first report arrives, fall
  // back to a time-interpolated bar so it isn't empty. A small floor keeps the bar visible at 0%.
  const barPct = progress
    ? Math.max(3, progress.percent)
    : estimatedSeconds
      ? Math.min(95, (elapsed / estimatedSeconds) * 100)
      : null;

  return (
    <div className="flex justify-center items-center" style={{ minHeight: '60vh' }}>
      <div className="text-center" style={{ maxWidth: 480, width: '100%' }}>
        {/* Animated icon */}
        <div className="mb-6">
          <CpuIcon className="size-12 text-primary opacity-85" aria-hidden="true" />
        </div>

        <h5 className="mb-1">Analysing file…</h5>

        {fileMeta ? (
          <p className="text-muted-foreground mb-6" style={{ fontSize: '0.9rem' }}>
            <FileCodeIcon className="mr-1" aria-hidden="true" />
            <strong>{fileMeta.fileName}</strong>
            <span className="ml-2 text-muted-foreground">({formatBytes(fileMeta.fileSize)})</span>
          </p>
        ) : (
          <p className="text-muted-foreground mb-6" style={{ fontSize: '0.9rem' }}>
            Fetching file details…
          </p>
        )}

        {/* Current stage (real backend milestone) */}
        {progress && (
          <p className="mb-2 text-foreground" style={{ fontSize: '0.85rem' }}>
            <span className="text-muted-foreground">
              Stage {progress.stageIndex} of {progress.totalStages}:
            </span>{' '}
            <strong>{progress.stage}…</strong>
          </p>
        )}

        {/* Progress bar */}
        {barPct != null && (
          <div
            className="flex overflow-hidden rounded-full bg-primary/15 mb-4"
            style={{ height: 8 }}
          >
            <div
              className="flex h-full items-center justify-center bg-primary text-xs text-primary-foreground transition-[width] duration-300 tp-progress-striped"
              role="progressbar"
              aria-valuenow={Math.round(barPct)}
              aria-valuemin={0}
              aria-valuemax={100}
              style={{ width: `${barPct}%`, transition: 'width 0.4s ease' }}
            />
          </div>
        )}

        {/* Timer row */}
        <div className="flex justify-between text-muted-foreground" style={{ fontSize: '0.82rem' }}>
          <span>
            <TimerIcon className="mr-1" aria-hidden="true" />
            Elapsed: <strong className="text-foreground">{tick(elapsed)}</strong>
          </span>
          {estimatedSeconds != null && (
            <span>
              Est. time: <strong className="text-foreground">~{tick(estimatedSeconds)}</strong>
            </span>
          )}
        </div>

        {/* Stages included in the estimate */}
        {fileMeta && (
          <p className="text-muted-foreground mt-2 mb-0" style={{ fontSize: '0.78rem' }}>
            Estimate includes{' '}
            {enabledStages.length > 0 ? (
              <strong className="text-foreground">{enabledStages.join(', ')}</strong>
            ) : (
              'core parsing only'
            )}
            .
          </p>
        )}

        {/* Hint */}
        <p className="text-muted-foreground mt-2 mb-0" style={{ fontSize: '0.78rem' }}>
          Larger files take longer. You can leave this page and come back — analysis continues in
          the background.
        </p>
      </div>
    </div>
  );
};
