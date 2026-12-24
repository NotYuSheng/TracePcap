import type { ReactNode } from 'react';
import { InfoPopover } from '@components/common/InfoPopover';
import { EscapableOverlayTrigger } from '@components/common/EscapableOverlayTrigger';
import './SourceTag.css';
import { InfoIcon } from 'lucide-react';

/**
 * Says where a section's numbers come from ("nDPI", "tshark") right beside its heading; clicking
 * it explains how they are worked out. Visible, so nobody has to guess an info icon exists. Used
 * by the Overview's cards and the Artifacts tab's sections (#1528).
 */
export function SourceTag({
  id,
  source,
  title,
  docs = 'features/analysis-overview',
  docsAnchor,
  children,
}: {
  id: string;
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
          kind="How it's measured"
          title={title}
          source={source}
          docs={docs}
          docsAnchor={docsAnchor}
        >
          {children}
        </InfoPopover>
      }
    >
      <button
        type="button"
        className="tp-source-tag"
        aria-label={`How this is worked out: from ${source}`}
      >
        from {source}
        <InfoIcon aria-hidden="true" className="ml-1" />
      </button>
    </EscapableOverlayTrigger>
  );
}
