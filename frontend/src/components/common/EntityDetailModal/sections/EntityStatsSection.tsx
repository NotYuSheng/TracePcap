import {
  Table,
  TableHeader,
  TableBody,
  TableRow,
  TableHead,
  TableCell,
} from '@/components/ui/table';
import { Alert } from '@components/common/Alert';
import { Spinner } from '@components/common/Spinner/Spinner';
import { formatBytes, formatNumber } from '../format';
import type { EntityStats } from '../types';

interface EntityStatsSectionProps {
  stats: EntityStats | null;
  statsLoading: boolean;
  statsError: string | null;
  onSelectPeer: (ip: string) => void;
}

/** Aggregate stats + top-peer table for APPLICATION/PROTOCOL entities. */
export function EntityStatsSection({
  stats,
  statsLoading,
  statsError,
  onSelectPeer,
}: EntityStatsSectionProps) {
  return (
    <>
      {statsLoading && (
        <div className="text-center py-6">
          <Spinner size="sm" className="text-primary" />
          <p className="text-muted-foreground mt-2 text-sm">Loading stats…</p>
        </div>
      )}
      {statsError && (
        <Alert variant="warning" className="py-2 text-sm">
          {statsError}
        </Alert>
      )}
      {!statsLoading && !statsError && stats && (
        <>
          <div className="flex flex-wrap gap-3 mb-4">
            <div className="flex-1 text-center">
              <div className="font-bold text-lg">{formatNumber(stats.conversationCount)}</div>
              <small className="text-muted-foreground">Conversations</small>
            </div>
            <div className="flex-1 text-center">
              <div className="font-bold text-lg">{formatNumber(stats.packetCount)}</div>
              <small className="text-muted-foreground">Packets</small>
            </div>
            <div className="flex-1 text-center">
              <div className="font-bold text-lg">{formatBytes(stats.totalBytes)}</div>
              <small className="text-muted-foreground">Total bytes</small>
            </div>
          </div>

          {stats.topPeers.length > 0 && (
            <>
              <h6 className="border-b pb-1 mb-2">
                Top IPs{stats.topPeers.length === 10 ? ' (top 10)' : ''}
              </h6>
              <div className="rounded border overflow-hidden">
                <Table className="mb-0">
                  <TableHeader className="bg-muted/50" style={{ fontSize: '0.8rem' }}>
                    <TableRow>
                      <TableHead>IP Address</TableHead>
                      <TableHead className="text-right">Bytes</TableHead>
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {stats.topPeers.map(peer => (
                      <TableRow
                        key={peer.ip}
                        style={{ cursor: 'pointer' }}
                        role="button"
                        tabIndex={0}
                        onClick={() => onSelectPeer(peer.ip)}
                        onKeyDown={e => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            onSelectPeer(peer.ip);
                          }
                        }}
                        title="View IP details"
                      >
                        <TableCell className="font-mono text-sm">{peer.ip}</TableCell>
                        <TableCell className="text-right text-sm">
                          {formatBytes(peer.bytes)}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            </>
          )}
        </>
      )}
    </>
  );
}
