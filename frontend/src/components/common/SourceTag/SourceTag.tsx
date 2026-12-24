import type { ReactNode } from 'react';
import { InfoPopover } from '@components/common/InfoPopover';
import { EscapableOverlayTrigger } from '@components/common/EscapableOverlayTrigger';
import './SourceTag.css';
import { InfoIcon } from 'lucide-react';
import { cn } from '@/lib/utils';

/**
 * Says where a section's numbers come from ("nDPI", "tshark") right beside its heading; clicking
 * it explains how they are worked out. Visible, so nobody has to guess an info icon exists. Used
 * by every section heading that explains itself: the Overview's cards, the Artifacts tab, the
 * story's panels, the ATT&CK tab, the host drawer's sections. Help on a single field or control
 * uses InfoHint instead.
 */
export function SourceTag({
  id,
  source,
  title,
  docs = 'features/analysis-overview',
  docsAnchor,
  kind = "How it's measured",
  className,
  width,
  children,
}: {
  id: string;
  /** The popover's small label: "How it's measured" for numbers, "How it works" for a process. */
  kind?: string;
  /** Extra classes for the pill, e.g. its gap from the heading. */
  className?: string;
  /** The popover's widest, in px, for a longer note. */
  width?: number;
  source: string;
  title: string;
  /** The docs page that explains it (the Overview's by default). */
  docs?: string;
  /** The section on that docs page, when it has its own. */
  docsAnchor?: string;
  children: ReactNode;
}) {
  return (
    <EscapableOverlayTrigger
      trigger="click"
      placement="bottom"
      overlay={
        <InfoPopover
          id={id}
          kind={kind}
          title={title}
          source={source}
          docs={docs}
          docsAnchor={docsAnchor}
          width={width}
        >
          {children}
        </InfoPopover>
      }
    >
      <button
        type="button"
        className={cn('tp-source-tag', className)}
        // The title tells two pills with the same source apart ("the device, unchecked").
        aria-label={`How this is worked out: ${title}, from ${source}`}
      >
        from {source}
        <InfoIcon aria-hidden="true" className="ml-1" />
      </button>
    </EscapableOverlayTrigger>
  );
}
