import { useState } from 'react';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import type { CaptureSpan } from '@/features/monitor/utils/timelineMap';
import { CaptureSpanSlider } from '../CaptureSpanSlider';

const ordered = [1, 2, 3, 4].map(
  n =>
    ({
      id: `s${n}`,
      fileId: `f${n}`,
      fileName: `week${n}.pcap`,
      snapshotOrder: n,
      startTime: null,
    }) as NetworkSnapshot
);

/** The slider as its page keeps it: the span in state, set on each commit. */
export function Harness() {
  const [span, setSpan] = useState<CaptureSpan>({ from: 0, to: 3 });
  return <CaptureSpanSlider ordered={ordered} span={span} onChange={setSpan} />;
}
