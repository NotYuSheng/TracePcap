import { useEffect, useState } from 'react';
import { Maximize, Minimize } from 'lucide-react';
import { Popover, PopoverAnchor, PopoverContent } from '@/components/ui/popover';
import { Button } from '@/components/ui/button';
import './FullscreenToggle.css';

interface Props {
  isFullscreen: boolean;
  onToggle: () => void;
  /**
   * Bumped when the user seems to be hunting for this button: the graph's Fit view pressed again
   * with nothing left to fit. Each bump points the user here with a short hint.
   */
  hintSignal?: number;
  /** A unique id for the hint popover, needed when more than one graph is on the page. */
  hintId?: string;
}

const HINT_MS = 6000;

/** The graph card's fullscreen button, which can point itself out to a user looking for it. */
export function FullscreenToggle({
  isFullscreen,
  onToggle,
  hintSignal = 0,
  hintId = 'fullscreen-hint',
}: Props) {
  const [hint, setHint] = useState(false);

  useEffect(() => {
    if (hintSignal === 0) return;
    setHint(true);
    const hide = setTimeout(() => setHint(false), HINT_MS);
    return () => clearTimeout(hide);
  }, [hintSignal]);

  const label = isFullscreen ? 'Exit fullscreen' : 'Fullscreen';
  return (
    <Popover open={hint} onOpenChange={open => !open && setHint(false)}>
      <PopoverAnchor asChild>
        <span className="inline-flex">
          <Button
            variant="link"
            size="sm"
            className={`p-0 text-muted-foreground${hint ? ' fullscreen-toggle-pulse rounded-[6px] [animation:fullscreen-toggle-pulse_1.2s_ease-out_3]' : ''}`}
            onClick={() => {
              setHint(false);
              onToggle();
            }}
            aria-label={label}
            title={label}
          >
            {isFullscreen ? <Minimize aria-hidden="true" /> : <Maximize aria-hidden="true" />}
          </Button>
        </span>
      </PopoverAnchor>
      {/* A status note, not a menu: clicks elsewhere (another Fit view press) don't dismiss it. It
          goes on a timer, on Escape, or on pressing the button. */}
      <PopoverContent
        id={hintId}
        role="status"
        side="bottom"
        align="end"
        className="fullscreen-hint w-auto max-w-[260px] p-2.5 text-[13px] leading-snug"
        onOpenAutoFocus={e => e.preventDefault()}
        onInteractOutside={e => e.preventDefault()}
      >
        {isFullscreen ? (
          <>
            To leave fullscreen, use this button. <strong>Fit view</strong> only re-centres the
            graph.
          </>
        ) : (
          <>
            Looking for fullscreen? It's this button. <strong>Fit view</strong>, at the bottom right
            of the graph, only re-centres it.
          </>
        )}
      </PopoverContent>
    </Popover>
  );
}
