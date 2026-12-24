import { useEffect, useRef, type ReactNode } from 'react';
import { useEscapeLayer } from '@utils/useEscapeLayer';
import './ChatLauncher.css';
import { ChevronDownIcon, MessageCircleMoreIcon } from 'lucide-react';

interface ChatLauncherProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  /** The chat itself; it stays mounted while closed so the conversation survives. */
  children: ReactNode;
}

/**
 * The capture chat as a round button at the bottom right that opens it in a panel above (canvas
 * Story H): the story stays readable behind it. Escape closes the panel, and only the panel.
 */
export function ChatLauncher({ open, onOpenChange, children }: ChatLauncherProps) {
  const panelRef = useRef<HTMLDivElement>(null);
  const buttonRef = useRef<HTMLButtonElement>(null);
  useEscapeLayer(() => onOpenChange(false), { ref: panelRef, enabled: open });

  // However it closed (Escape, its own minimise button), focus that was in the panel would drop to
  // the page's top once the panel hides: hand it back to the round button.
  const wasOpen = useRef(open);
  useEffect(() => {
    const active = document.activeElement;
    if (
      wasOpen.current &&
      !open &&
      (active === document.body || panelRef.current?.contains(active))
    ) {
      buttonRef.current?.focus();
    }
    wasOpen.current = open;
  }, [open]);

  return (
    <>
      <div
        ref={panelRef}
        className="chat-launcher-panel"
        role="dialog"
        aria-label="Ask about this capture"
        hidden={!open}
        data-testid="chat-panel"
      >
        {children}
      </div>
      <button
        ref={buttonRef}
        type="button"
        className={`chat-launcher-button${open ? ' open' : ''}`}
        aria-label={open ? 'Close the chat' : 'Ask about this capture'}
        aria-expanded={open}
        onClick={() => onOpenChange(!open)}
      >
        {open ? (
          <ChevronDownIcon aria-hidden="true" />
        ) : (
          <MessageCircleMoreIcon aria-hidden="true" />
        )}
      </button>
    </>
  );
}
