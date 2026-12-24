import type { ReactNode } from 'react';
import { InfoIcon } from 'lucide-react';
import { cn } from '@/lib/utils';
import { InfoPopover } from '@components/common/InfoPopover';
import {
  EscapableOverlayTrigger,
  type Placement,
} from '@components/common/EscapableOverlayTrigger/EscapableOverlayTrigger';

/**
 * Help on one field or control: a small ⓘ that opens an InfoPopover. A section heading that
 * explains itself uses SourceTag ("from tshark ⓘ") instead, so every heading reads the same.
 */
export function InfoHint({
  id,
  title,
  label,
  kind,
  source,
  docs,
  docsAnchor,
  placement = 'right',
  className,
  children,
}: {
  id: string;
  title: ReactNode;
  /** The button's accessible name, e.g. "About Port"; defaults to "About {title}" for a string title. */
  label?: string;
  kind?: string;
  source?: ReactNode;
  docs?: string;
  docsAnchor?: string;
  placement?: Placement;
  className?: string;
  children: ReactNode;
}) {
  return (
    <EscapableOverlayTrigger
      trigger="click"
      placement={placement}
      overlay={
        <InfoPopover
          id={id}
          kind={kind}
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
        className={cn(
          'tp-info-hint ml-1 inline-flex shrink-0 items-center rounded-sm text-muted-foreground align-middle hover:text-primary focus-visible:outline-2 focus-visible:outline-ring',
          className
        )}
        aria-label={label ?? (typeof title === 'string' ? `About ${title}` : 'About this')}
      >
        <InfoIcon aria-hidden="true" className="size-3.5" />
      </button>
    </EscapableOverlayTrigger>
  );
}
