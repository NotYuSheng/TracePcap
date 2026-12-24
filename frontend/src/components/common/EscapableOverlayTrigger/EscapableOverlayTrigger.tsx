import { useState, type ReactElement, type ReactNode } from 'react';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';

/** Where the popover opens, in react-bootstrap's terms (callers still pass these). */
export type Placement =
  | 'auto'
  | 'top'
  | 'bottom'
  | 'left'
  | 'right'
  | 'top-start'
  | 'top-end'
  | 'bottom-start'
  | 'bottom-end'
  | 'left-start'
  | 'left-end'
  | 'right-start'
  | 'right-end';

function sideAndAlign(placement: Placement): {
  side: 'top' | 'bottom' | 'left' | 'right';
  align: 'start' | 'center' | 'end';
} {
  if (placement === 'auto') return { side: 'bottom', align: 'center' };
  const [side, edge] = placement.split('-') as [
    'top' | 'bottom' | 'left' | 'right',
    string | undefined,
  ];
  return { side, align: edge === 'start' ? 'start' : edge === 'end' ? 'end' : 'center' };
}

interface EscapableOverlayTriggerProps {
  /** What opens: an InfoPopover, or any panel. */
  overlay: ReactNode;
  placement?: Placement;
  /** Always a click (kept for the call sites that say so). */
  trigger?: 'click' | 'click'[];
  /** The element that opens it: a button, or something focusable. */
  children: ReactElement;
}

/**
 * A click-toggled popover (info and help notes, small settings panels) on a shadcn Popover.
 * Radix stacks it with the app's dialogs, so one Escape closes it and nothing under it; a click
 * outside closes it too. The name stays from the SGDS version, which needed extra work for that.
 */
export function EscapableOverlayTrigger({
  overlay,
  placement = 'right',
  children,
}: EscapableOverlayTriggerProps) {
  const [open, setOpen] = useState(false);
  const { side, align } = sideAndAlign(placement);
  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>{children}</PopoverTrigger>
      <PopoverContent
        side={side}
        align={align}
        className="w-auto max-w-[min(92vw,420px)] overflow-hidden p-0"
      >
        {overlay}
      </PopoverContent>
    </Popover>
  );
}
