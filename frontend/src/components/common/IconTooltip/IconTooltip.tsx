import type { ReactElement } from 'react';
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip';

interface IconTooltipProps {
  /** What the icon button does, e.g. "Mark as reviewed". */
  text: string;
  placement?: 'top' | 'bottom' | 'left' | 'right';
  /** One element, usually an icon-only button that also carries the same text as its aria-label. */
  children: ReactElement;
}

/**
 * Hover and keyboard-focus text for an icon-only button: the button keeps its own onClick. A label
 * for an action, not an explainer (those open a Dialog or an EscapableOverlayTrigger popover).
 */
export function IconTooltip({ text, placement = 'top', children }: IconTooltipProps) {
  return (
    <TooltipProvider delayDuration={300}>
      <Tooltip>
        <TooltipTrigger asChild>{children}</TooltipTrigger>
        <TooltipContent side={placement}>{text}</TooltipContent>
      </Tooltip>
    </TooltipProvider>
  );
}
