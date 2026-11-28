import { useRef, type ReactNode } from 'react';
import { useEscapeLayer } from '@utils/useEscapeLayer';
import './ChatLauncher.css';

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
  const close = () => {
    onOpenChange(false);
    buttonRef.current?.focus();
  };
  useEscapeLayer(close, { ref: panelRef, enabled: open });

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
          <i className="bi bi-chevron-down" aria-hidden="true"></i>
        ) : (
          <i className="bi bi-chat-dots-fill" aria-hidden="true"></i>
        )}
      </button>
    </>
  );
}
