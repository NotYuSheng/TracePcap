import type { ReactNode } from 'react';
import { SourceTag } from '@components/common/SourceTag';
import { formatNumber } from '@/utils/formatters';
import './ArtifactPane.css';
import { Icon } from '@components/common/Icon';

interface Props {
  /** For the heading's id and the popover's. */
  id: string;
  icon: string;
  title: string;
  /** How many the capture has; the pill beside the heading. */
  count?: number | null;
  /** What the section lists, under the heading. */
  blurb: ReactNode;
  /** Where the section's rows come from, on the "from …" tag ("tshark", "nDPI"). */
  source: string;
  /** How the rows are worked out, in the tag's "How it's measured" popover. */
  measured: ReactNode;
  /** The popover's heading, e.g. "How the DNS lookups are counted". */
  measuredTitle: string;
  children: ReactNode;
}

/**
 * One Artifacts section's frame (#1528): a heading with an icon and a count, a "from tshark ⓘ"
 * tag that explains how the rows are worked out (as the Overview's cards do), then the section's
 * own toolbar, table edge to edge, and footer. Files and every other section share it, so they
 * all read the same.
 */
export function ArtifactPane({
  id,
  icon,
  title,
  count,
  blurb,
  source,
  measured,
  measuredTitle,
  children,
}: Props) {
  return (
    <section className="artifacts-pane" aria-labelledby={`${id}-title`}>
      <header className="artifacts-pane-head py-3 px-4 border-b border-b-(--tp-border)">
        <div className="artifacts-pane-title-row flex items-center flex-wrap gap-y-1.5 gap-x-2.5 mb-0.5">
          <h3 id={`${id}-title`} className="artifacts-pane-title">
            <Icon name={icon} aria-hidden="true" /> {title}
            {count != null && (
              <span className="artifacts-pane-count py-0 px-2 rounded-[10px] bg-(--tp-border) text-(--tp-text-muted) text-[0.78rem] font-semibold tabular-nums">
                {formatNumber(count)}
              </span>
            )}
          </h3>
          <SourceTag
            id={`${id}-measured`}
            source={source}
            title={measuredTitle}
            docs="features/artifacts"
          >
            {measured}
          </SourceTag>
        </div>
        <p className="artifacts-pane-blurb m-0 text-[0.8rem] text-(--tp-text-muted)">{blurb}</p>
      </header>
      {children}
    </section>
  );
}
