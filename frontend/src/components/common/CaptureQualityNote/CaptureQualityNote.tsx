import { useEffect, useState } from 'react';
import {
  captureQualityService,
  type CaptureQuality,
} from '@/features/captureQuality/captureQualityService';
import { ClipboardPlusIcon, TriangleAlertIcon } from 'lucide-react';

/**
 * How complete the capture is (#1268): gaps, connections already open when it began, sessions
 * Suricata stopped inspecting. Shown only when there is something to say, because its job is to
 * stop an absence (no alert, no answer) reading as a clean result.
 */
export function CaptureQualityNote({ fileId }: { fileId: string }) {
  const [q, setQ] = useState<CaptureQuality | null>(null);
  useEffect(() => {
    let live = true;
    captureQualityService
      .get(fileId)
      .then(r => live && setQ(r))
      .catch(() => live && setQ(null));
    return () => {
      live = false;
    };
  }, [fileId]);
  if (!q || q.notes.length === 0) return null;
  return (
    <div className="text-sm mt-2" data-testid="capture-quality">
      <div className="font-semibold text-muted-foreground mb-1">
        <ClipboardPlusIcon aria-hidden="true" className="mr-1" />
        Capture completeness
      </div>
      <ul className="mb-0 pl-4">
        {q.notes.map(n => (
          <li
            key={n.kind}
            className={
              n.level === 'warning' ? 'text-amber-700 dark:text-amber-300' : 'text-muted-foreground'
            }
            data-testid={`capture-quality-${n.kind}`}
          >
            {n.level === 'warning' && <TriangleAlertIcon aria-hidden="true" className="mr-1" />}
            {n.text}
          </li>
        ))}
      </ul>
    </div>
  );
}
