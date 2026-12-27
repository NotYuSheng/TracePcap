import { useState } from 'react';
import { Button } from '@/components/ui/button';
import type { CheckedFilter } from '@/features/chat/chatService';
import { FilterPacketsDrawer } from './FilterPacketsDrawer';
import { CircleCheckIcon } from 'lucide-react';

/** A display filter the chat checked against this capture: Copy, and Show packets (#1161). */
export function FilterCard({ fileId, filter }: { fileId: string; filter: CheckedFilter }) {
  const [copied, setCopied] = useState(false);
  const [show, setShow] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(filter.expression);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  };
  const n = filter.matches ?? 0;
  return (
    <div className="chat-filter mt-2 mx-0 mb-0.5 border border-[#ddd6fe] bg-[color-mix(in_srgb,_var(--primary)_5%,_transparent)] rounded-[10px] py-2 px-2.5">
      <code className="chat-filter-expr text-[0.78rem] text-[#3b1891] [word-break:break-word] whitespace-pre-wrap dark:text-[#c4b5fd]">
        {filter.expression}
      </code>
      <div className="chat-filter-foot">
        <span className="text-muted-foreground text-sm">
          <CircleCheckIcon aria-hidden="true" className="mr-1" />
          Valid · {n.toLocaleString()} {n === 1 ? 'packet matches' : 'packets match'}
        </span>
        <Button variant="outline" size="sm" onClick={copy}>
          {copied ? 'Copied' : 'Copy'}
        </Button>
        <Button variant="outline" size="sm" onClick={() => setShow(true)} disabled={n === 0}>
          Show packets
        </Button>
      </div>
      {show && (
        <FilterPacketsDrawer
          fileId={fileId}
          filter={filter.expression}
          onHide={() => setShow(false)}
        />
      )}
    </div>
  );
}
