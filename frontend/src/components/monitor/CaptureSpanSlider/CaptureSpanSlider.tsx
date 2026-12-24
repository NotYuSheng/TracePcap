import { useState } from 'react';
import { Slider } from '@/components/ui/slider';
import { formatDate } from '@/utils/formatters/time';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import type { CaptureSpan } from '@/features/monitor/utils/timelineMap';

const when = (s: NetworkSnapshot) => (s.startTime ? formatDate(s.startTime) : s.fileName);

/**
 * Which captures the timeline map covers (#367): two handles over the network's captures, oldest
 * on the left. The label follows the drag; the map changes when the handle is let go, so dragging
 * doesn't load every capture on the way.
 */
export function CaptureSpanSlider({
  ordered,
  span,
  onChange,
}: {
  /** The network's captures, oldest first. */
  ordered: NetworkSnapshot[];
  span: CaptureSpan;
  onChange: (span: CaptureSpan) => void;
}) {
  const [draft, setDraft] = useState<[number, number]>([span.from, span.to]);
  // A span set from outside ("All captures") moves the handles too. Adjusted while rendering, not
  // by remounting, so a handle being moved with the keyboard keeps its focus.
  const [seen, setSeen] = useState(span);
  if (seen.from !== span.from || seen.to !== span.to) {
    setSeen(span);
    setDraft([span.from, span.to]);
  }
  const [from, to] = draft;
  const last = ordered.length - 1;
  const whole = from === 0 && to === last;

  return (
    <div className="mb-3" data-testid="capture-span">
      <div className="flex items-baseline gap-2 text-sm mb-2">
        <span className="font-semibold" aria-live="polite">
          {from === to
            ? `Capture ${from + 1} of ${ordered.length}`
            : `Captures ${from + 1} to ${to + 1} of ${ordered.length}`}
        </span>
        <span className="text-muted-foreground truncate">
          {when(ordered[from])}
          {from !== to && ` to ${when(ordered[to])}`}
        </span>
        {!whole && (
          <button
            type="button"
            className="ml-auto text-primary hover:underline"
            onClick={() => onChange({ from: 0, to: last })}
          >
            All captures
          </button>
        )}
      </div>
      <Slider
        min={0}
        max={last}
        step={1}
        minStepsBetweenThumbs={0}
        value={draft}
        thumbLabels={['First capture shown', 'Last capture shown']}
        onValueChange={v => setDraft([v[0], v[1]])}
        onValueCommit={v => onChange({ from: v[0], to: v[1] })}
      />
      <div className="flex justify-between text-xs text-muted-foreground mt-1" aria-hidden="true">
        <span>{when(ordered[0])}</span>
        <span>{when(ordered[last])}</span>
      </div>
    </div>
  );
}
