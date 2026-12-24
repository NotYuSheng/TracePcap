import { formatClock, formatDate } from '@/utils/formatters/time';
import { Spinner } from '@components/common/Spinner/Spinner';
import { useEffect, useState, useMemo } from 'react';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { NativeSelect } from '@/components/ui/native-select';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ResponsiveContainer,
  ReferenceLine,
} from 'recharts';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import type { TimelineDataPoint } from '@/types';
import { timelineService } from '@/features/timeline/services/timelineService';
import { parseDateTime } from '@/utils/dateUtils';
import { formatBytes, formatNumber, formatInterval } from '@/utils/formatters';

// Same palette as TrafficTimeline
const PROTOCOL_COLORS = [
  '#0d6efd',
  '#198754',
  '#dc3545',
  '#ffc107',
  '#0dcaf0',
  '#6f42c1',
  '#fd7e14',
  '#20c997',
  '#d63384',
  '#6c757d',
  '#adb5bd',
];
function protocolColor(i: number): string {
  return PROTOCOL_COLORS[i % PROTOCOL_COLORS.length];
}

const GRANULARITY_OPTIONS: { label: string; seconds: number }[] = [
  { label: '1s', seconds: 1 },
  { label: '5s', seconds: 5 },
  { label: '30s', seconds: 30 },
  { label: '1m', seconds: 60 },
  { label: '5m', seconds: 300 },
  { label: '10m', seconds: 600 },
  { label: '30m', seconds: 1800 },
  { label: '1h', seconds: 3600 },
  { label: '1d', seconds: 86400 },
];

function formatSnapLabel(snap: NetworkSnapshot): string {
  if (snap.startTime) {
    const ms = parseDateTime(snap.startTime as unknown as string | number[]);
    return formatDate(ms, { year: false });
  }
  return snap.fileName;
}

function effectiveInterval(points: TimelineDataPoint[]): number | null {
  if (points.length < 2) return null;
  return Math.round(
    (points[points.length - 1].timestamp - points[0].timestamp) / (points.length - 1) / 1000
  );
}

interface ChartBin {
  label: string; // x-axis tick label
  snapLabel: string; // snapshot label for tooltip
  timestamp: number;
  packets: number;
  bytes: number;
  protocols: Record<string, number>;
  isBoundary?: boolean; // true on first bin of each snapshot
}

interface TooltipProps {
  active?: boolean;
  payload?: Array<{ name?: string; value?: number; color?: string; payload?: ChartBin }>;
  label?: string;
  viewMode: 'packets' | 'bytes';
}

function CustomTooltip({ active, payload, label, viewMode }: TooltipProps) {
  if (!active || !payload || payload.length === 0) return null;
  const total = payload.reduce((s, e) => s + (e.value ?? 0), 0);
  const snapLabel = payload[0]?.payload?.snapLabel;
  return (
    <Card className="shadow-sm" style={{ minWidth: 200 }}>
      <CardContent className="p-2 text-sm">
        {snapLabel && (
          <p className="mb-0 text-muted-foreground" style={{ fontSize: '0.7rem' }}>
            {snapLabel}
          </p>
        )}
        <p className="mb-1 font-semibold">{label}</p>
        <div className="mb-1">
          <strong>Total {viewMode === 'packets' ? 'Packets' : 'Bytes'}:</strong>{' '}
          {viewMode === 'packets' ? formatNumber(total) : formatBytes(total)}
        </div>
        {payload.length > 1 && (
          <ul className="list-none pl-0 mb-0 mt-1">
            {[...payload].reverse().map(e => (
              <li key={e.name} className="flex justify-between gap-4">
                <span style={{ color: e.color }}>{e.name}</span>
                <span>
                  {viewMode === 'packets' ? formatNumber(e.value ?? 0) : formatBytes(e.value ?? 0)}
                </span>
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}

interface Props {
  snapshots: NetworkSnapshot[];
}

export const SnapshotTrafficChart = ({ snapshots }: Props) => {
  const [allPoints, setAllPoints] = useState<Map<string, TimelineDataPoint[]>>(new Map());
  const [loading, setLoading] = useState(false);
  const [viewMode, setViewMode] = useState<'packets' | 'bytes'>('packets');
  const [granularity, setGranularity] = useState<number | 'auto'>('auto');

  const sorted = useMemo(
    () => [...snapshots].sort((a, b) => a.snapshotOrder - b.snapshotOrder),
    [snapshots]
  );

  useEffect(() => {
    if (sorted.length === 0) return;
    setLoading(true);
    const interval = granularity === 'auto' ? undefined : granularity;
    Promise.all(
      sorted.map(snap =>
        timelineService
          .getTimelineData(snap.fileId, interval)
          .then(points => ({ snapId: snap.id, points }))
      )
    )
      .then(results => {
        const map = new Map<string, TimelineDataPoint[]>();
        for (const r of results) map.set(r.snapId, r.points);
        setAllPoints(map);
      })
      .finally(() => setLoading(false));
  }, [sorted, granularity]);

  // Compute auto label from first snapshot's data
  const autoLabel = useMemo(() => {
    const firstPoints = allPoints.get(sorted[0]?.id ?? '');
    if (!firstPoints) return 'Auto';
    const secs = effectiveInterval(firstPoints);
    return secs !== null ? `Auto (${formatInterval(secs)})` : 'Auto';
  }, [allPoints, sorted]);

  // Flatten all snapshot bins into one chart array, with boundary markers
  const { chartData, boundaryIndices } = useMemo(() => {
    const bins: ChartBin[] = [];
    const boundaries: number[] = [];

    for (const snap of sorted) {
      const points = allPoints.get(snap.id) ?? [];
      const snapLabel = formatSnapLabel(snap);
      let first = true;
      for (const pt of points) {
        if (first) boundaries.push(bins.length);
        bins.push({
          label: formatClock(pt.timestamp, { seconds: false }),
          snapLabel,
          timestamp: pt.timestamp,
          packets: pt.packetCount,
          bytes: pt.bytes,
          protocols: pt.protocols ?? {},
          isBoundary: first,
        });
        first = false;
      }
    }
    return { chartData: bins, boundaryIndices: boundaries };
  }, [allPoints, sorted]);

  const allProtocols = useMemo(() => {
    const totals: Record<string, number> = {};
    for (const bin of chartData) {
      for (const [proto, count] of Object.entries(bin.protocols)) {
        totals[proto] = (totals[proto] ?? 0) + count;
      }
    }
    return Object.entries(totals)
      .sort((a, b) => b[1] - a[1])
      .map(([p]) => p);
  }, [chartData]);

  const rechartsData = useMemo(
    () =>
      chartData.map(bin => {
        if (viewMode === 'bytes') return { ...bin };
        const entry: Record<string, unknown> = { ...bin };
        for (const proto of allProtocols) entry[proto] = bin.protocols[proto] ?? 0;
        return entry;
      }),
    [chartData, viewMode, allProtocols]
  );

  if (snapshots.length < 2) return null;

  return (
    <div>
      <div className="flex justify-between items-center mb-4 flex-wrap gap-2">
        <span className="text-muted-foreground text-sm">
          Traffic bins across {sorted.length} snapshots — vertical lines mark snapshot boundaries
        </span>
        <div className="flex items-center gap-2 flex-wrap">
          <div className="flex items-center gap-1">
            <label className="text-muted-foreground text-sm mb-0">Granularity:</label>
            <NativeSelect
              size="sm"
              style={{ width: 'auto' }}
              value={granularity === 'auto' ? 'auto' : String(granularity)}
              onChange={e => {
                const val = e.target.value;
                setGranularity(val === 'auto' ? 'auto' : Number(val));
              }}
            >
              <option value="auto">{autoLabel}</option>
              {GRANULARITY_OPTIONS.map(({ label, seconds }) => (
                <option key={seconds} value={String(seconds)}>
                  {label}
                </option>
              ))}
            </NativeSelect>
          </div>
          <div role="group" className="inline-flex items-center gap-1">
            <Button
              variant={viewMode === 'packets' ? 'default' : 'outline'}
              onClick={() => setViewMode('packets')}
            >
              Packets
            </Button>
            <Button
              variant={viewMode === 'bytes' ? 'default' : 'outline'}
              onClick={() => setViewMode('bytes')}
            >
              Bytes
            </Button>
          </div>
        </div>
      </div>

      {loading ? (
        <div className="flex items-center justify-center py-12 text-muted-foreground">
          <Spinner animation="border" size="sm" className="mr-2" />
          Loading traffic data…
        </div>
      ) : (
        <ResponsiveContainer width="100%" height={300}>
          <BarChart
            data={rechartsData}
            margin={{ top: 4, right: 16, left: 0, bottom: 0 }}
            barCategoryGap="10%"
          >
            <CartesianGrid strokeDasharray="3 3" vertical={false} />
            <XAxis dataKey="snapLabel" tick={{ fontSize: 11 }} interval="preserveStartEnd" />
            <YAxis
              tickFormatter={v => (viewMode === 'packets' ? formatNumber(v) : formatBytes(v))}
              tick={{ fontSize: 11 }}
              width={60}
            />
            <Tooltip
              content={<CustomTooltip viewMode={viewMode} />}
              wrapperStyle={{ zIndex: 9999 }}
            />
            {/* Snapshot boundary lines */}
            {boundaryIndices.slice(1).map(idx => (
              <ReferenceLine
                key={idx}
                x={rechartsData[idx]?.snapLabel as string}
                stroke="#6c757d"
                strokeDasharray="4 2"
                strokeWidth={1.5}
              />
            ))}
            {viewMode === 'packets' ? (
              <>
                <Legend
                  wrapperStyle={{ fontSize: 12 }}
                  // the swatch carries the series colour; the label stays readable on any theme
                  formatter={(value: string) => <span className="text-foreground">{value}</span>}
                />
                {allProtocols.map((proto, i) => (
                  <Bar
                    key={proto}
                    dataKey={proto}
                    stackId="a"
                    fill={protocolColor(i)}
                    isAnimationActive={false}
                  />
                ))}
              </>
            ) : (
              <Bar dataKey="bytes" fill="#0d6efd" isAnimationActive={false} />
            )}
          </BarChart>
        </ResponsiveContainer>
      )}
    </div>
  );
};
