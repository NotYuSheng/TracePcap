import { formatClock, formatDate } from '@/utils/formatters/time';
import { useState, useMemo } from 'react';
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
  Cell,
} from 'recharts';
import type { TimelineDataPoint } from '@/types';
import { formatTimestamp, formatBytes, formatNumber, formatInterval } from '@/utils/formatters';
import { OTHER_SERIES, selectProtocolSeries, toProtocolCounts } from './protocolSeries';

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

// Distinct colours for protocols, indexed by rank up to MAX_CHART_PROTOCOLS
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
];

const OTHER_COLOR = '#adb5bd';

/** Derive the effective bin interval (seconds) from the returned data. */
function effectiveInterval(data: TimelineDataPoint[]): number | null {
  if (data.length < 2) return null;
  return Math.round(
    (data[data.length - 1].timestamp - data[0].timestamp) / (data.length - 1) / 1000
  );
}

interface CustomTooltipProps {
  active?: boolean;
  payload?: Array<{ name?: string; value?: number; color?: string }>;
  label?: number;
  viewMode: 'packets' | 'bytes';
}

function CustomTooltip({ active, payload, label, viewMode }: CustomTooltipProps) {
  if (!active || !payload || payload.length === 0 || typeof label !== 'number') return null;
  const total = payload.reduce((s, e) => s + (e.value ?? 0), 0);
  return (
    <Card className="shadow-sm" style={{ minWidth: '220px' }}>
      <CardContent className="p-2">
        <p className="mb-2 font-semibold text-sm">{formatTimestamp(label)}</p>
        <div className="mb-1 text-sm">
          <strong>Total {viewMode === 'packets' ? 'Packets' : 'Bytes'}:</strong>{' '}
          {viewMode === 'packets' ? formatNumber(total) : formatBytes(total)}
        </div>
        {viewMode === 'packets' && payload.length > 1 && (
          <ul className="list-none pl-0 mb-0 mt-1 text-sm">
            {[...payload].reverse().map(entry => (
              <li key={entry.name} className="flex justify-between gap-4">
                <span style={{ color: entry.color }}>{entry.name}</span>
                <span>{formatNumber(entry.value ?? 0)}</span>
              </li>
            ))}
          </ul>
        )}
      </CardContent>
    </Card>
  );
}

interface TrafficTimelineProps {
  data: TimelineDataPoint[];
  granularity: number | 'auto';
  onGranularityChange: (g: number | 'auto') => void;
}

export const TrafficTimeline = ({
  data,
  granularity,
  onGranularityChange,
}: TrafficTimelineProps) => {
  const [viewMode, setViewMode] = useState<'packets' | 'bytes'>('packets');

  const autoLabel = useMemo(() => {
    const secs = effectiveInterval(data);
    return secs !== null ? `Auto (${formatInterval(secs)})` : 'Auto';
  }, [data]);

  const protocolSeries = useMemo(() => selectProtocolSeries(data), [data]);

  // Build chart data: each bin gets a key per protocol (packets mode) or total bytes
  const chartData = useMemo(
    () =>
      data.map(point => {
        const entry: Record<string, number | string> = { timestamp: point.timestamp };
        if (viewMode === 'packets') {
          Object.assign(entry, toProtocolCounts(point, protocolSeries));
        } else {
          entry['bytes'] = point.bytes;
        }
        return entry;
      }),
    [data, viewMode, protocolSeries]
  );

  const xAxisTickFormatter = useMemo(() => {
    const secs = effectiveInterval(data);
    return (ts: number) => {
      if (secs !== null && secs >= 86400) return formatDate(ts, { year: false });
      if (secs !== null && secs >= 3600)
        return `${formatDate(ts, { year: false })} ${formatClock(ts, { seconds: false })}`;
      return formatClock(ts, { seconds: false });
    };
  }, [data]);

  return (
    <div className="traffic-timeline">
      <div className="flex flex-wrap justify-between items-center gap-2 mb-4">
        <h5 className="mb-0">Traffic Over Time</h5>
        <div className="flex items-center gap-2 flex-wrap">
          <div className="flex items-center gap-1">
            <label htmlFor="granularity-select" className="text-muted-foreground text-sm mb-0">
              Granularity:
            </label>
            <NativeSelect
              id="granularity-select"
              size="sm"
              style={{ width: 'auto' }}
              value={granularity === 'auto' ? 'auto' : String(granularity)}
              onChange={e => {
                const val = e.target.value;
                onGranularityChange(val === 'auto' ? 'auto' : Number(val));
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
          <div aria-label="View mode" role="group" className="inline-flex items-center gap-1">
            <Button
              type="button"
              variant={viewMode === 'packets' ? 'default' : 'outline'}
              onClick={() => setViewMode('packets')}
            >
              Packets
            </Button>
            <Button
              type="button"
              variant={viewMode === 'bytes' ? 'default' : 'outline'}
              onClick={() => setViewMode('bytes')}
            >
              Bytes
            </Button>
          </div>
        </div>
      </div>

      <ResponsiveContainer width="100%" height={400}>
        <BarChart
          data={chartData}
          margin={{ top: 10, right: 30, left: 0, bottom: 0 }}
          barCategoryGap="20%"
        >
          <CartesianGrid strokeDasharray="3 3" vertical={false} />
          <XAxis dataKey="timestamp" tickFormatter={xAxisTickFormatter} />
          <YAxis
            tickFormatter={value =>
              viewMode === 'packets' ? formatNumber(value) : formatBytes(value)
            }
          />
          <Tooltip
            content={<CustomTooltip viewMode={viewMode} />}
            wrapperStyle={{ zIndex: 9999 }}
          />
          {viewMode === 'packets' ? (
            <>
              <Legend
                formatter={(value: string) => <span className="text-foreground">{value}</span>}
              />
              {protocolSeries.protocols.map((proto, i) => (
                <Bar
                  key={proto}
                  dataKey={proto}
                  stackId="a"
                  fill={PROTOCOL_COLORS[i]}
                  isAnimationActive={false}
                />
              ))}
              {protocolSeries.hasOther && (
                <Bar
                  dataKey={OTHER_SERIES}
                  stackId="a"
                  fill={OTHER_COLOR}
                  isAnimationActive={false}
                />
              )}
            </>
          ) : (
            <Bar dataKey="bytes" fill="#0d6efd" isAnimationActive={false}>
              {chartData.map((_, i) => (
                <Cell key={i} fill="#0d6efd" fillOpacity={0.8} />
              ))}
            </Bar>
          )}
        </BarChart>
      </ResponsiveContainer>

      <div className="mt-4">
        <small className="text-muted-foreground">
          <strong>Tip:</strong> Hover over a bar to see the protocol breakdown for that time window.
          Each colour represents a protocol, with the less common ones grouped as Other. Use
          granularity to zoom in or out.
        </small>
      </div>
    </div>
  );
};
