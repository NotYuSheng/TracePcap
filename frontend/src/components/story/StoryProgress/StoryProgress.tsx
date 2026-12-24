import { Card, CardContent } from '@/components/ui/card';
import { Spinner } from '@components/common/Spinner/Spinner';
import { BookOpenTextIcon, CircleCheckIcon } from 'lucide-react';

interface StoryProgressProps {
  elapsedSeconds: number;
  timeoutLabel: string;
}

/**
 * Typical local-model story generation time. The bar is paced against this and eased toward — but
 * never reaching — 100%, so it can't claim "done" before the real story arrives (this view unmounts
 * at that point). It's an *estimated* progression: TracePcap generates the story in one synchronous
 * call with no per-phase feed, so steps advance on elapsed time, not a server-reported percentage.
 */
const ESTIMATED_TOTAL_SEC = 255;
const CEILING = 96;

/** The real phases of story generation, each with the progress % at which it is considered done. */
const STEPS: { label: string; completeAt: number }[] = [
  { label: 'Running deterministic analysis — findings, aggregates, timeline', completeAt: 6 },
  {
    label: 'Investigating the capture — the model runs evidence queries (slowest step)',
    completeAt: 55,
  },
  { label: 'Writing the narrative from the confirmed findings', completeAt: 92 },
  { label: 'Finalising the story', completeAt: 100 },
];

export function StoryProgress({ elapsedSeconds, timeoutLabel }: StoryProgressProps) {
  const pct = Math.min(CEILING, Math.round((elapsedSeconds / ESTIMATED_TOTAL_SEC) * CEILING));
  const minutes = Math.floor(elapsedSeconds / 60);
  const seconds = elapsedSeconds % 60;
  const elapsed =
    minutes > 0 ? `${minutes}m ${seconds.toString().padStart(2, '0')}s` : `${seconds}s`;

  const stepState = (index: number): 'completed' | 'active' | 'pending' => {
    const startAt = index === 0 ? 0 : STEPS[index - 1].completeAt;
    if (pct >= STEPS[index].completeAt) return 'completed';
    if (pct >= startAt) return 'active';
    return 'pending';
  };

  return (
    <div className="grid grid-cols-12 gap-x-6 justify-center py-6">
      <div className="col-span-12 lg:col-span-8">
        <Card>
          <CardContent className="p-6 md:p-12">
            <div className="text-center mb-6">
              <BookOpenTextIcon
                style={{ fontSize: '2.5rem' }}
                aria-hidden="true"
                className="text-primary"
              />
              <h4 className="mt-4 mb-1">Generating the network traffic story</h4>
              <p className="text-muted-foreground mb-0">
                Deterministic analysis has run; the model is now investigating the capture and
                writing the narrative.
              </p>
            </div>

            <div className="mb-6">
              {STEPS.map((step, i) => {
                const state = stepState(i);
                return (
                  <div
                    key={i}
                    className="flex items-center mb-4"
                    style={{ opacity: state === 'pending' ? 0.55 : 1 }}
                  >
                    <span
                      className="mr-2 inline-flex items-center justify-center"
                      style={{ width: 24 }}
                    >
                      {state === 'completed' ? (
                        <CircleCheckIcon aria-hidden="true" className="text-success" />
                      ) : state === 'active' ? (
                        <Spinner size="sm" className="text-primary" />
                      ) : (
                        <span
                          className="inline-flex items-center justify-center border rounded-full text-muted-foreground"
                          style={{ width: 20, height: 20, fontSize: '0.7rem' }}
                        >
                          {i + 1}
                        </span>
                      )}
                    </span>
                    <span
                      className={state === 'completed' ? 'text-muted-foreground' : ''}
                      style={{ fontSize: '0.9rem' }}
                    >
                      {step.label}
                    </span>
                  </div>
                );
              })}
            </div>

            <div
              className="flex overflow-hidden rounded-full bg-primary/15 mb-4"
              style={{ height: 22 }}
            >
              <div
                className="flex h-full items-center justify-center bg-primary text-xs text-primary-foreground transition-[width] duration-300 tp-progress-striped"
                role="progressbar"
                style={{ width: `${pct}%` }}
                aria-valuenow={pct}
                aria-valuemin={0}
                aria-valuemax={100}
              >
                {pct}%
              </div>
            </div>

            <div className="text-center">
              <small className="text-muted-foreground">
                Elapsed <strong>{elapsed}</strong> · usually ~4 min on a local model · times out at{' '}
                {timeoutLabel}
              </small>
            </div>
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
