import { Button } from '@/components/ui/button';
import type { AiJob } from '@/features/aiJobs/aiJobs.types';
import { clock, placeInLine, runningFor, shortDuration } from '@/features/aiJobs/aiJobText';
import { useNow } from '@/features/aiJobs/useNow';
import './AiJobStatus.css';
import { Icon } from '@components/common/Icon';

interface Props {
  job: AiJob;
  /** What it's doing, e.g. "Rewriting the story". */
  doing: string;
  /** What happens when it's done, e.g. "The new story replaces this one when it's ready." */
  whenDone: string;
  onCancel?: () => void;
  cancelling?: boolean;
  /** One small line, for a card or a dialog: no bar, Cancel as a link. */
  compact?: boolean;
}

/**
 * A background AI job, shown where it was asked for: waiting (its place in line, Cancel) or
 * running (how long so far, how long it usually takes). The page around it stays usable.
 */
export function AiJobStatus({ job, doing, whenDone, onCancel, cancelling, compact }: Props) {
  const now = useNow();
  const waiting = job.status === 'WAITING';
  const elapsed = runningFor(job, now);
  const typical = job.typicalMs ?? null;
  const share = typical ? Math.min(0.95, elapsed / typical) : null;

  if (compact) {
    return (
      <div
        className="ai-job-status-line text-sm text-muted-foreground"
        role="status"
        data-testid="ai-job-status"
      >
        <Icon
          name={waiting ? 'bi-hourglass-split' : 'bi-stars'}
          aria-hidden="true"
          className="mr-1"
        />
        {waiting ? (
          <>Waiting for the model · {placeInLine(job.position)}.</>
        ) : (
          <>
            {doing} · {shortDuration(elapsed)}
            {typical ? `, usually about ${shortDuration(typical)}` : ''}.
          </>
        )}{' '}
        {whenDone}
        {waiting && onCancel && (
          <>
            {' '}
            <Button
              variant="link"
              size="sm"
              className="p-0 align-baseline"
              onClick={onCancel}
              disabled={cancelling}
            >
              Cancel
            </Button>
          </>
        )}
      </div>
    );
  }

  return (
    <div className="ai-job-status" role="status" data-testid="ai-job-status">
      <Icon
        name={waiting ? 'bi-hourglass-split' : 'bi-stars'}
        aria-hidden="true"
        className="ai-job-status-icon"
      />
      <div className="ai-job-status-text">
        {waiting ? (
          <>
            <strong>Waiting for the model</strong>
            <span className="text-muted-foreground">
              {' '}
              · {placeInLine(job.position)} · asked {clock(job.createdAt)}
            </span>
            <div className="text-muted-foreground text-sm">
              It starts as soon as the model is free. You can leave this page or reload it.{' '}
              {whenDone}
            </div>
          </>
        ) : (
          <>
            <strong>{doing} in the background</strong>
            <span className="text-muted-foreground">
              {' '}
              · started {clock(job.startedAt)} · {shortDuration(elapsed)} so far
              {typical ? `, usually about ${shortDuration(typical)}` : ''}
            </span>
            <div className="text-muted-foreground text-sm">
              You can leave this page or reload it. {whenDone}
            </div>
            {share !== null && (
              <div className="ai-job-status-bar" aria-hidden="true">
                <i style={{ width: `${Math.round(share * 100)}%` }} />
              </div>
            )}
          </>
        )}
      </div>
      {waiting && onCancel && (
        <Button variant="outline" size="sm" onClick={onCancel} disabled={cancelling}>
          Cancel
        </Button>
      )}
    </div>
  );
}
