import type { ReactNode } from 'react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Sheet, SheetContent, SheetFooter, SheetHeader, SheetTitle } from '@/components/ui/sheet';
import { cn } from '@/lib/utils';
import './SideDrawer.css';

interface SideDrawerProps {
  show: boolean;
  onHide: () => void;
  title: ReactNode;
  /** id for the title, used as the dialog's aria-labelledby. */
  titleId: string;
  /** A count beside the title, e.g. active filters. Hidden when 0 or absent. */
  badge?: number;
  /** Extra class on the drawer, for content-specific styling. */
  className?: string;
  /** Wider (640px), for forms with tables or several columns. */
  wide?: boolean;
  /** Shows the × (default). False while work is running that closing must not cut off. */
  closable?: boolean;
  /** Where to portal the drawer; pass the fullscreen element so it shows in fullscreen. */
  container?: HTMLElement;
  footer?: ReactNode;
  children: ReactNode;
}

/**
 * A full-height sheet on the right edge (shadcn Sheet): Escape, the backdrop and the × close it
 * through `onHide`, and Radix stacks it with the other dialogs so Escape closes only the topmost.
 * Every form that adds or edits something opens in one; centred dialogs are for viewers,
 * explainers and yes/no confirmations.
 */
export function SideDrawer({
  show,
  onHide,
  title,
  titleId,
  badge,
  className,
  wide,
  closable = true,
  container,
  footer,
  children,
}: SideDrawerProps) {
  return (
    <Sheet open={show} onOpenChange={open => !open && onHide()}>
      <SheetContent
        side="right"
        container={container}
        showCloseButton={closable}
        aria-labelledby={titleId}
        aria-describedby={undefined}
        className={cn(
          'side-drawer w-full gap-0 sm:max-w-[440px]',
          wide && 'side-drawer-wide sm:max-w-[640px]',
          className
        )}
      >
        <SheetHeader className="border-b px-5 py-3.5">
          <SheetTitle
            id={titleId}
            className="side-drawer-title flex items-center text-base font-bold"
          >
            {title}
            {badge !== undefined && badge > 0 && <Badge className="ml-2">{badge}</Badge>}
          </SheetTitle>
        </SheetHeader>
        <div className="side-drawer-body flex-1 overflow-y-auto px-5 py-4">{children}</div>
        {footer && (
          <SheetFooter className="side-drawer-footer flex-row flex-nowrap gap-2.5 border-t px-5 py-3">
            {footer}
          </SheetFooter>
        )}
      </SheetContent>
    </Sheet>
  );
}

/** The filter drawers' footer: Clear all, and a primary button that closes the drawer. */
export function FilterDrawerFooter({
  onClearAll,
  canClear,
  onDone,
  doneLabel,
}: {
  onClearAll: () => void;
  canClear: boolean;
  onDone: () => void;
  doneLabel: string;
}) {
  return (
    <>
      <Button variant="outline" onClick={onClearAll} disabled={!canClear}>
        Clear all
      </Button>
      <Button className="side-drawer-primary flex-1" onClick={onDone}>
        {doneLabel}
      </Button>
    </>
  );
}

/** The muted count after a filter chip's label; nothing while counts load or for a missing value. */
export function FilterPillCount({ n }: { n: number | undefined }) {
  if (n === undefined) return null;
  return <span className="filter-pill-count">{n.toLocaleString()}</span>;
}
