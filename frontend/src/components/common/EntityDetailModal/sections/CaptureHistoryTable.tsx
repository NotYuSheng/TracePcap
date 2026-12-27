import { formatDateTime } from '@/utils/formatters/time';
import { useEffect, useState } from 'react';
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
import { Pagination } from '@components/common/Pagination/Pagination';
import { useNavigate } from 'react-router-dom';
import type { EntityHistoryEntry } from '@/features/notes/services/entityNotesService';
import { formatBytes, formatNumber } from '../format';
import { HistoryIcon } from 'lucide-react';

interface CaptureHistoryTableProps {
  history: EntityHistoryEntry[];
  historyLoading: boolean;
  historyError: string | null;
  onClose: () => void;
}

const PAGE_SIZE = 10;

/** Generic capture history: which uploaded files this entity appeared in. */
export function CaptureHistoryTable({
  history,
  historyLoading,
  historyError,
  onClose,
}: CaptureHistoryTableProps) {
  const navigate = useNavigate();
  const [page, setPage] = useState(1);
  const totalPages = Math.ceil(history.length / PAGE_SIZE);
  const visible = history.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);

  // Keep the current page in range as the history data changes (e.g. entity switch/refetch).
  useEffect(() => {
    if (page > totalPages && totalPages > 0) setPage(totalPages);
  }, [page, totalPages]);

  return (
    <div className="mt-6">
      <h6 className="text-muted-foreground font-semibold mb-2">
        <HistoryIcon className="mr-1" aria-hidden="true" />
        Capture History
      </h6>
      {historyLoading && (
        <div className="text-muted-foreground text-sm py-2">
          <Spinner size="sm" className="mr-2" />
          Loading…
        </div>
      )}
      {historyError && (
        <Alert variant="warning" className="py-2 text-sm">
          {historyError}
        </Alert>
      )}
      {!historyLoading && !historyError && history.length === 0 && (
        <p className="text-muted-foreground text-sm italic">Not seen in any uploaded files.</p>
      )}
      {!historyLoading && !historyError && history.length > 0 && (
        <>
          <div className="rounded border overflow-hidden">
            <Table className="mb-0">
              <TableHeader className="bg-muted/50" style={{ fontSize: '0.8rem' }}>
                <TableRow>
                  <TableHead className="text-muted-foreground font-normal">File</TableHead>
                  <TableHead className="text-muted-foreground font-normal">Capture Start</TableHead>
                  <TableHead className="text-right text-muted-foreground font-normal">
                    Packets
                  </TableHead>
                  <TableHead className="text-right text-muted-foreground font-normal">
                    Bytes
                  </TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {visible.map(entry => (
                  <TableRow
                    key={entry.fileId}
                    style={{ cursor: 'pointer' }}
                    role="button"
                    tabIndex={0}
                    onClick={() => {
                      onClose();
                      navigate(`/analysis/${entry.fileId}`);
                    }}
                    onKeyDown={e => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        onClose();
                        navigate(`/analysis/${entry.fileId}`);
                      }
                    }}
                    title="Open in analysis"
                  >
                    <TableCell className="text-sm">{entry.fileName}</TableCell>
                    <TableCell className="text-sm text-muted-foreground">
                      {entry.startTime ? formatDateTime(entry.startTime) : '—'}
                    </TableCell>
                    <TableCell className="text-right text-sm text-muted-foreground">
                      {entry.packetCount != null ? formatNumber(entry.packetCount) : '—'}
                    </TableCell>
                    <TableCell className="text-right text-sm text-muted-foreground">
                      {entry.totalBytes != null ? formatBytes(entry.totalBytes) : '—'}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
          {totalPages > 1 && (
            <Pagination
              currentPage={page}
              totalPages={totalPages}
              totalItems={history.length}
              pageSize={PAGE_SIZE}
              onPageChange={setPage}
              showPageSizeSelector={false}
            />
          )}
        </>
      )}
    </div>
  );
}
