import { useEffect, useState } from 'react';
import { Label } from '@/components/ui/label';
import { NativeSelect } from '@/components/ui/native-select';
import { apiClient } from '@/services/api/client';
import { MONITOR_ENDPOINTS } from '@/services/api/endpoints';
import type { NetworkSettings, NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import { DEFAULT_NETWORK_SETTINGS } from '@/features/monitor/utils/presence';
import { formatBytes, formatNumber } from '@/utils/formatters';
import { formatDate } from '@/utils/formatters/time';

/** A host's traffic in one capture, against its usual (#429). */
interface TopTalker {
  ip: string;
  sent: number;
  received: number;
  total: number;
  flows: number;
  usualSent?: number | null;
  usualTotal?: number | null;
  sentRatio?: number | null;
  totalRatio?: number | null;
  local: boolean;
}

type By = 'TOTAL' | 'SENT' | 'FLOWS';

interface Props {
  networkId: string;
  snapshots: NetworkSnapshot[];
  settings?: NetworkSettings;
}

/**
 * The hosts inside the network that moved the most in a capture (#429), each against its usual:
 * the median of its earlier captures. What it sent is the exfiltration lens, so a host sending far
 * more than usual is marked, by the network's own spike setting.
 */
export function TopTalkersPanel({ networkId, snapshots, settings }: Props) {
  const [snapshotId, setSnapshotId] = useState<string>(snapshots[snapshots.length - 1]?.id ?? '');
  const [by, setBy] = useState<By>('TOTAL');
  const [answer, setAnswer] = useState<{ key: string; rows?: TopTalker[]; error?: string } | null>(
    null
  );
  const spike = settings?.volumeSpikeRatio ?? DEFAULT_NETWORK_SETTINGS.volumeSpikeRatio ?? 5;
  // The same rule as the VOLUME_SPIKE events: the ratio, and the floor, so the two agree.
  const floor = settings?.volumeSpikeMinBytes ?? DEFAULT_NETWORK_SETTINGS.volumeSpikeMinBytes ?? 0;
  const key = `${snapshotId}|${by}`;

  useEffect(() => {
    if (!snapshotId) return;
    let alive = true;
    apiClient
      .get<TopTalker[]>(MONITOR_ENDPOINTS.TOP_TALKERS(networkId, snapshotId), {
        params: { by, limit: 10 },
      })
      .then(r => alive && setAnswer({ key: `${snapshotId}|${by}`, rows: r.data }))
      .catch(
        () =>
          alive &&
          setAnswer({ key: `${snapshotId}|${by}`, error: 'Couldn’t load the top talkers.' })
      );
    return () => {
      alive = false;
    };
  }, [networkId, snapshotId, by]);

  const current = answer?.key === key ? answer : null;

  return (
    <div data-testid="top-talkers">
      <div className="flex gap-2 flex-wrap items-end mb-2">
        <div>
          <Label htmlFor="top-talkers-capture" className="text-sm mb-1">
            Capture
          </Label>
          <NativeSelect
            id="top-talkers-capture"
            size="sm"
            value={snapshotId}
            onChange={e => setSnapshotId(e.target.value)}
          >
            {[...snapshots].reverse().map(s => (
              <option key={s.id} value={s.id}>
                {s.fileName ?? 'capture'}
                {s.startTime ? ` · ${formatDate(s.startTime as unknown as string)}` : ''}
              </option>
            ))}
          </NativeSelect>
        </div>
        <div>
          <Label htmlFor="top-talkers-by" className="text-sm mb-1">
            Most
          </Label>
          <NativeSelect
            id="top-talkers-by"
            size="sm"
            value={by}
            onChange={e => setBy(e.target.value as By)}
          >
            <option value="TOTAL">traffic</option>
            <option value="SENT">sent (uploads)</option>
            <option value="FLOWS">conversations</option>
          </NativeSelect>
        </div>
      </div>
      {!current && <p className="text-sm text-muted-foreground mb-0">Loading…</p>}
      {current?.error && <p className="text-sm text-destructive mb-0">{current.error}</p>}
      {current?.rows && current.rows.length === 0 && (
        <p className="text-sm text-muted-foreground mb-0">No traffic inside the network.</p>
      )}
      {current?.rows && current.rows.length > 0 && (
        <div className="overflow-x-auto">
          <table className="data-table data-table-sm mb-1 align-middle">
            <thead>
              <tr>
                <th>Host</th>
                <th className="text-right">Sent</th>
                <th className="text-right">Received</th>
                <th className="text-right">Conversations</th>
                <th>Against its usual</th>
              </tr>
            </thead>
            <tbody>
              {current.rows.map(t => {
                const sentHigh = t.sentRatio != null && t.sentRatio >= spike && t.sent >= floor;
                const totalHigh = t.totalRatio != null && t.totalRatio >= spike && t.total >= floor;
                return (
                  <tr key={t.ip}>
                    <td className="font-mono">{t.ip}</td>
                    <td className={`text-right${sentHigh ? ' text-danger font-semibold' : ''}`}>
                      {formatBytes(t.sent)}
                    </td>
                    <td className="text-right">{formatBytes(t.received)}</td>
                    <td className="text-right">{formatNumber(t.flows)}</td>
                    <td className="text-sm">
                      {t.usualTotal == null ? (
                        <span className="text-muted-foreground">
                          no usual yet (needs two earlier captures)
                        </span>
                      ) : sentHigh ? (
                        <span className="text-destructive">
                          sent {t.sentRatio}× its usual {formatBytes(t.usualSent ?? 0)}
                        </span>
                      ) : totalHigh ? (
                        <span className="text-amber-700 dark:text-amber-300">
                          {t.totalRatio}× its usual {formatBytes(t.usualTotal)}
                        </span>
                      ) : (
                        <span className="text-muted-foreground">
                          {t.totalRatio ?? '—'}× its usual {formatBytes(t.usualTotal)}
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      <p className="text-sm text-muted-foreground mb-0">
        Its usual is the median of its earlier captures. Marked, as a spike is: {spike}× or more,
        and at least {formatBytes(floor)} (the network’s settings).
      </p>
    </div>
  );
}
