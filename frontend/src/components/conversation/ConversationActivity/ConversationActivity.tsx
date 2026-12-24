import { useEffect, useState } from 'react';
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';
import { formatBytes, formatNumber, formatSpan } from '@/utils/formatters';
import { formatClock } from '@/utils/formatters/time';

/** A conversation's traffic over its own time (#430). */
interface Activity {
  start: string;
  end: string;
  bucketMs: number;
  buckets: { at: string; sent: number; received: number; packets: number }[];
  packetsStored: number;
  packetCount: number;
}

interface Props {
  conversationId: string;
  /** Who "sent" is: the conversation's source. */
  source: string;
  destination: string;
}

/** Sent above the line, received below: when in the conversation its traffic moved, and which way. */
export function ConversationActivity({ conversationId, source, destination }: Props) {
  const [answer, setAnswer] = useState<{ id: string; data?: Activity; error?: boolean } | null>(
    null
  );

  useEffect(() => {
    let alive = true;
    apiClient
      .get<Activity>(API_ENDPOINTS.CONVERSATION_ACTIVITY(conversationId), {
        params: { buckets: 60 },
      })
      .then(r => alive && setAnswer({ id: conversationId, data: r.data }))
      .catch(() => alive && setAnswer({ id: conversationId, error: true }));
    return () => {
      alive = false;
    };
  }, [conversationId]);

  const current = answer?.id === conversationId ? answer : null;
  if (!current) return <div className="text-sm text-muted-foreground">Loading its activity…</div>;
  if (current.error || !current.data)
    return <div className="text-sm text-muted-foreground">Its activity couldn’t be read.</div>;
  const a = current.data;
  if (a.packetsStored === 0)
    return (
      <div className="text-sm text-muted-foreground">
        No packets stored to draw its activity from.
      </div>
    );
  const rows = a.buckets.map(b => ({
    at: b.at,
    sent: b.sent,
    received: -b.received,
    packets: b.packets,
  }));

  return (
    <div data-testid="conversation-activity">
      <div className="text-sm text-muted-foreground mb-1">
        In {formatNumber(a.buckets.length)} stretches of {formatSpan(a.bucketMs)}: sent by {source}{' '}
        above, from {destination} below.
      </div>
      <div style={{ height: 120 }}>
        <ResponsiveContainer width="100%" height="100%">
          <BarChart
            data={rows}
            stackOffset="sign"
            margin={{ top: 4, right: 4, bottom: 0, left: 4 }}
          >
            <XAxis
              dataKey="at"
              tickFormatter={v => formatClock(v)}
              minTickGap={40}
              tick={{ fontSize: 10 }}
            />
            <YAxis hide />
            <Tooltip
              formatter={(v, name) => [
                formatBytes(Math.abs(Number(v ?? 0))),
                name === 'sent' ? `Sent by ${source}` : `From ${destination}`,
              ]}
              labelFormatter={v => formatClock(v as string)}
            />
            <Bar
              dataKey="sent"
              stackId="d"
              fill="var(--tp-primary, #6f42c1)"
              isAnimationActive={false}
            />
            <Bar
              dataKey="received"
              stackId="d"
              fill="var(--tp-text-muted, #6c757d)"
              isAnimationActive={false}
            />
          </BarChart>
        </ResponsiveContainer>
      </div>
      {a.packetsStored < a.packetCount && (
        <div className="text-sm text-muted-foreground">
          Drawn from {formatNumber(a.packetsStored)} of its {formatNumber(a.packetCount)} packets:
          the rest weren’t kept.
        </div>
      )}
    </div>
  );
}
