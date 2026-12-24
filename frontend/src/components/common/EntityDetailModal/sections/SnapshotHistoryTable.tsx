import { useState, useEffect, useMemo } from 'react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import {
  Table,
  TableHeader,
  TableBody,
  TableRow,
  TableHead,
  TableCell,
} from '@/components/ui/table';
import { Spinner } from '@components/common/Spinner/Spinner';
import { Pagination } from '@components/common/Pagination';
import { RoleEditModal } from '@components/common/RoleEditModal';
import type { EntityType } from '@/features/notes/services/entityNotesService';
import { formatSnapTime } from '../format';
import { hashBadgeStyle } from '@/utils/hueChip';
import type { IpSnapshotEntry } from '../types';
import { HistoryIcon, PencilIcon, TriangleAlertIcon, WorkflowIcon } from 'lucide-react';
import { Icon } from '@components/common/Icon';

const HISTORY_PAGE_SIZE = 10;

interface SnapshotHistoryTableProps {
  entityType: EntityType;
  entityKey: string;
  ipSnapHistory: IpSnapshotEntry[];
  ipHistoryLoading: boolean;
  /** Called after a per-snapshot role is saved/dismissed so the parent can refetch. */
  onRoleChanged?: () => void;
}

/** Per-snapshot MAC/device/protocol/role history for an IP, with per-snapshot role editing (#369). */
export function SnapshotHistoryTable({
  entityType,
  entityKey,
  ipSnapHistory,
  ipHistoryLoading,
  onRoleChanged,
}: SnapshotHistoryTableProps) {
  const [editing, setEditing] = useState<{ fileId: string; name: string } | null>(null);
  // Sort by snapshot capture order (monotonic with date). Latest-first by default.
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc');
  const [page, setPage] = useState(1);

  const sortedHistory = useMemo(
    () =>
      [...ipSnapHistory].sort((a, b) =>
        sortDir === 'desc'
          ? b.snap.snapshotOrder - a.snap.snapshotOrder
          : a.snap.snapshotOrder - b.snap.snapshotOrder
      ),
    [ipSnapHistory, sortDir]
  );
  const toggleSort = () => {
    setSortDir(d => (d === 'desc' ? 'asc' : 'desc'));
    setPage(1);
  };

  const totalPages = Math.max(1, Math.ceil(sortedHistory.length / HISTORY_PAGE_SIZE));
  // Derive the active page during render so a shrunken dataset can't slice out of
  // range for the one frame before the useEffect below clamps `page`.
  const activePage = Math.min(page, totalPages);
  const pagedHistory = sortedHistory.slice(
    (activePage - 1) * HISTORY_PAGE_SIZE,
    activePage * HISTORY_PAGE_SIZE
  );

  // Reset to page 1 when the modal is reused for a different entity, so the next
  // entity doesn't open on a stale page inherited from the previous one.
  useEffect(() => {
    setPage(1);
  }, [entityKey]);

  // Clamp back into range if the data shrinks (e.g. the modal is reused for another entity).
  useEffect(() => {
    if (page > totalPages) setPage(totalPages);
  }, [page, totalPages]);

  // Chronological order (oldest→newest) for the "MAC changed vs previous snapshot" comparison,
  // which must stay correct regardless of the display sort direction.
  const prevMacBySnapId = useMemo(() => {
    const chronological = [...ipSnapHistory].sort(
      (a, b) => a.snap.snapshotOrder - b.snap.snapshotOrder
    );
    const map = new Map<string, string | null | undefined>();
    chronological.forEach((entry, i) => {
      map.set(entry.snap.id, i > 0 ? chronological[i - 1].host?.mac : undefined);
    });
    return map;
  }, [ipSnapHistory]);

  return (
    <div className="mt-6">
      <h6 className="text-muted-foreground font-semibold mb-2">
        <HistoryIcon className="mr-1" aria-hidden="true" />
        Snapshot History
      </h6>
      {ipHistoryLoading && (
        <div className="text-muted-foreground text-sm py-2">
          <Spinner size="sm" className="mr-2" />
          Loading…
        </div>
      )}
      {!ipHistoryLoading && ipSnapHistory.length === 0 && (
        <p className="text-muted-foreground text-sm italic">Not seen in any snapshots.</p>
      )}
      {!ipHistoryLoading && ipSnapHistory.length > 0 && (
        <div className="rounded border overflow-hidden">
          <Table className="mb-0">
            <TableHeader className="bg-muted/50" style={{ fontSize: '0.8rem' }}>
              <TableRow>
                <TableHead className="text-muted-foreground font-normal">#</TableHead>
                <TableHead
                  className="text-muted-foreground font-normal select-none"
                  style={{ cursor: 'pointer' }}
                  onClick={toggleSort}
                  title="Sort by capture date"
                  aria-sort={sortDir === 'desc' ? 'descending' : 'ascending'}
                >
                  Snapshot
                  <Icon
                    name={sortDir === 'desc' ? 'bi-sort-down' : 'bi-sort-up'}
                    className="ml-1"
                    aria-hidden="true"
                  />
                </TableHead>
                <TableHead className="text-muted-foreground font-normal">
                  {entityType === 'DEVICE' ? 'IP(s)' : 'MAC Address'}
                </TableHead>
                <TableHead className="text-muted-foreground font-normal">Device Type</TableHead>
                <TableHead className="text-muted-foreground font-normal">Role</TableHead>
                <TableHead className="text-muted-foreground font-normal">
                  Protocols / Apps
                </TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {pagedHistory.map(
                ({ snap, host, protocols, apps, roleLabel, roleOrigin, roleStale, macs, ips }) => (
                  <TableRow key={snap.id}>
                    <TableCell>
                      <small className="text-muted-foreground">{snap.snapshotOrder + 1}</small>
                    </TableCell>
                    <TableCell>
                      <small className="text-muted-foreground block">{formatSnapTime(snap)}</small>
                      <small
                        className="text-muted-foreground break-words"
                        style={{ fontSize: '0.7rem' }}
                      >
                        {snap.fileName}
                      </small>
                    </TableCell>
                    {entityType === 'DEVICE' ? (
                      <TableCell>
                        {ips.length === 0 ? (
                          <code style={{ fontSize: '0.75rem' }}>—</code>
                        ) : (
                          <div className="flex flex-col gap-1">
                            {ips.map(ip => (
                              <code key={ip} style={{ fontSize: '0.75rem' }}>
                                {ip}
                              </code>
                            ))}
                          </div>
                        )}
                        {ips.length > 1 && (
                          <Badge
                            variant="danger"
                            className="ml-1"
                            style={{ fontSize: '0.6rem' }}
                            title="This MAC claimed more than one IP in this snapshot — a device using multiple addresses (router/NAT, or spoofing)"
                          >
                            <WorkflowIcon className="mr-1" aria-hidden="true" />
                            conflict — {ips.length} IPs
                          </Badge>
                        )}
                      </TableCell>
                    ) : (
                      <TableCell>
                        {macs.length === 0 ? (
                          <code style={{ fontSize: '0.75rem' }}>—</code>
                        ) : (
                          <div className="flex flex-col gap-1">
                            {macs.map(m => (
                              <code key={m} style={{ fontSize: '0.75rem' }}>
                                {m}
                              </code>
                            ))}
                          </div>
                        )}
                        {macs.length > 1 && (
                          <Badge
                            variant="danger"
                            className="ml-1"
                            style={{ fontSize: '0.6rem' }}
                            title="This IP was claimed by more than one MAC in this snapshot — possible overlapping networks"
                          >
                            <WorkflowIcon className="mr-1" aria-hidden="true" />
                            conflict — {macs.length} MACs
                          </Badge>
                        )}
                        {host?.mac &&
                          prevMacBySnapId.get(snap.id) &&
                          host.mac !== prevMacBySnapId.get(snap.id) && (
                            <Badge
                              variant="warning"
                              className="ml-1"
                              style={{ fontSize: '0.65rem' }}
                            >
                              changed
                            </Badge>
                          )}
                      </TableCell>
                    )}
                    <TableCell>
                      <small className="text-muted-foreground">{host?.deviceType ?? '—'}</small>
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center gap-1">
                        {roleLabel ? (
                          <small>{roleLabel}</small>
                        ) : (
                          <small className="text-muted-foreground">—</small>
                        )}
                        {roleLabel && roleOrigin === 'CARRIED_FORWARD' && (
                          <Badge
                            variant="light"
                            className="border"
                            style={{ fontSize: '0.55rem', fontWeight: 400 }}
                            title="Inherited from an earlier snapshot (carried forward), not set here"
                          >
                            carried
                          </Badge>
                        )}
                        {roleStale && (
                          <Badge
                            variant="warning"
                            style={{ fontSize: '0.6rem' }}
                            title="Label flagged stale in this snapshot"
                          >
                            <TriangleAlertIcon aria-hidden="true" />
                          </Badge>
                        )}
                        <Button
                          variant="link"
                          size="sm"
                          className="p-0 ml-1 text-muted-foreground"
                          style={{ fontSize: '0.75rem', lineHeight: 1 }}
                          title="Edit role for this snapshot"
                          onClick={() => setEditing({ fileId: snap.fileId, name: snap.fileName })}
                        >
                          <PencilIcon aria-hidden="true" />
                        </Button>
                      </div>
                    </TableCell>
                    <TableCell>
                      {protocols.length === 0 && apps.length === 0 ? (
                        <small className="text-muted-foreground">—</small>
                      ) : (
                        <div className="flex flex-wrap gap-1">
                          {protocols.map((p, i) => (
                            <Badge
                              key={`proto-${p}-${i}`}
                              style={{ fontSize: '0.65rem', fontWeight: 400, ...hashBadgeStyle(p) }}
                            >
                              {p}
                            </Badge>
                          ))}
                          {apps.map((a, i) => (
                            <Badge
                              key={`app-${a}-${i}`}
                              style={{ fontSize: '0.65rem', fontWeight: 400, ...hashBadgeStyle(a) }}
                            >
                              {a}
                            </Badge>
                          ))}
                        </div>
                      )}
                    </TableCell>
                  </TableRow>
                )
              )}
            </TableBody>
          </Table>
        </div>
      )}
      {!ipHistoryLoading && sortedHistory.length > HISTORY_PAGE_SIZE && (
        <div className="mt-2">
          <Pagination
            currentPage={activePage}
            totalPages={totalPages}
            totalItems={sortedHistory.length}
            pageSize={HISTORY_PAGE_SIZE}
            onPageChange={setPage}
          />
        </div>
      )}

      {editing && (
        <RoleEditModal
          entityType={entityType}
          entityKey={entityKey}
          fileId={editing.fileId}
          snapshotName={editing.name}
          onClose={() => setEditing(null)}
          onSaved={() => onRoleChanged?.()}
        />
      )}
    </div>
  );
}
