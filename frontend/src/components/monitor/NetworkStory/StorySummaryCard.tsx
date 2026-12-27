import { ArrowRightIcon } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import type { NetworkStory } from '@/features/monitor/types/networkStory.types';
import { formatDateTime } from '@/utils/formatters/time';
import { rangeLabel } from './storyText';

/**
 * The gist of the network's latest story on Overview: its headline and summary, and a way into the
 * Story tab, where it's read in full and written for another range.
 */
export function StorySummaryCard({
  story,
  captures,
  onOpen,
}: {
  story: NetworkStory | null;
  /** How many captures the network has now: a story over fewer is out of date. */
  captures: number;
  onOpen: () => void;
}) {
  const done = story?.status === 'COMPLETED' ? story : null;
  const narrative = Array.isArray(done?.story?.narrative) ? done.story.narrative : [];
  const summary = narrative.find(s => s && s.type === 'summary');
  const whole = done && done.fromNumber === 1 && done.toNumber === captures;
  return (
    <Card data-testid="story-summary-card">
      <CardContent>
        <div className="flex items-center gap-2 mb-2">
          <h2 className="h6 mb-0">Story</h2>
          {done && done.fromNumber != null && done.toNumber != null && (
            <span className="text-sm text-muted-foreground">
              {whole ? 'the whole timeline' : rangeLabel(done.fromNumber, done.toNumber)} · written{' '}
              {formatDateTime(done.generatedAt)}
            </span>
          )}
          <Button variant="link" size="sm" className="ml-auto" onClick={onOpen}>
            {done ? 'Read the story' : 'Write the story'}
            <ArrowRightIcon className="ml-1" aria-hidden="true" />
          </Button>
        </div>
        {done ? (
          <>
            {done.story?.headline && <p className="font-semibold mb-1">{done.story.headline}</p>}
            {(summary?.lede ?? summary?.content) && (
              <p className="text-sm text-muted-foreground mb-0">
                {summary?.lede ?? summary?.content}
              </p>
            )}
          </>
        ) : (
          <p className="text-sm text-muted-foreground mb-0">
            No story yet. The Story tab has the AI investigate the captures you pick (the whole
            timeline by default) and tell how the network changed.
          </p>
        )}
      </CardContent>
    </Card>
  );
}
