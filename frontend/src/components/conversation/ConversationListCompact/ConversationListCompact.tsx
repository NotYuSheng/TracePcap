import { formatClock } from '@/utils/formatters/time';
import type { Conversation } from '@/types';
import { formatBytes } from '@/utils/formatters';
import { getAppColor, getTextColor } from '@/utils/appColors';
import './ConversationListCompact.css';
import { FlagIcon } from 'lucide-react';

function endpoint(ip: string, port?: number) {
  return (
    <>
      {ip}
      {port ? <span className="ccl-port text-(--tp-text-muted)">:{port}</span> : null}
    </>
  );
}

/**
 * Conversations B: one compact row per conversation, endpoints over app, flag, size and time.
 * The selected row is marked; the page shows its detail beside the list.
 */
export function ConversationListCompact({
  conversations,
  selectedId,
  onSelect,
}: {
  conversations: Conversation[];
  selectedId: string | null;
  onSelect: (c: Conversation, index: number) => void;
}) {
  return (
    <ul className="ccl" aria-label="Conversations">
      {conversations.map((c, i) => {
        const app = c.appName ?? c.protocol?.name ?? '—';
        const color = getAppColor(app);
        const flagged =
          c.flowRisks.length + c.customSignatures.length + c.suricataAlerts.length > 0;
        const on = c.id === selectedId;
        return (
          <li key={c.id}>
            <button
              type="button"
              className={`ccl-row${on ? ' active' : ''}`}
              aria-current={on ? 'true' : undefined}
              data-conversation-id={c.id}
              onClick={() => onSelect(c, i)}
            >
              <span className="ccl-ends">
                {endpoint(c.endpoints[0].ip, c.endpoints[0].port)} →{' '}
                {endpoint(c.endpoints[1].ip, c.endpoints[1].port)}
              </span>
              <span className="ccl-meta flex items-center gap-2 text-[0.75rem] text-(--tp-text-muted)">
                <span
                  className="ccl-app py-[1px] px-2 rounded-[10px] text-[0.7rem] font-semibold"
                  style={{ backgroundColor: color, color: getTextColor(color) }}
                >
                  {app}
                </span>
                {flagged && (
                  <span className="ccl-flag text-[#b45309] font-medium dark:text-[#fcd34d]">
                    <FlagIcon aria-hidden="true" /> flagged
                  </span>
                )}
                <span className="ccl-size ml-auto tabular-nums">
                  {formatBytes(c.totalBytes)} · {formatClock(c.startTime)}
                </span>
              </span>
            </button>
          </li>
        );
      })}
    </ul>
  );
}
