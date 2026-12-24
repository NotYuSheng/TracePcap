import { formatDate } from '@/utils/formatters/time';

import { SideDrawer } from '@components/common/SideDrawer';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { isAxiosError } from 'axios';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { Check } from '@components/common/Check';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogFooter,
} from '@/components/ui/dialog';
import { Alert } from '@components/common/Alert';
import { Spinner } from '@components/common/Spinner/Spinner';
import { PermissionLock } from '@components/common/PermissionLock';
import { useMe, usePermission } from '@/features/me/useMe';
import { Pagination } from '@components/common/Pagination/Pagination';
import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';
import { parseDateTime } from '@/utils/dateUtils';
import { formatBytes } from '@/utils/formatters';
import { EXPIRING_WITHIN_MS, expiresAt, notesOf, statusOf } from './fileStatus';
import {
  captureKeepService,
  EXTEND_DAYS,
  extendedTo,
  ownExpiry,
} from '@/features/captureKeep/captureKeepService';
import './FileList.css';
import '@/features/captureKeep/captureKeep.css';
import { SYSTEM_ACTOR, uploaderWords } from '@utils/actorWords';
import { EllipsisIcon } from 'lucide-react';
import { Icon } from '@components/common/Icon';

// Exported so contractConformance.test-d.ts can check it against the backend's
// FileMetadataDto. It is a deliberate subset — this list renders only these fields.
export interface FileMetadata {
  fileId: string;
  fileName: string;
  fileSize: number;
  uploadedAt: string | number[];
  status: string;
  source?: string;
  enableNdpi?: boolean;
  enableSuricata?: boolean;
  enableFileExtraction?: boolean;
  packetCount?: number | null;
  packetsRemoved?: boolean;
  keepForever?: boolean;
  /** Its own deletion time, when someone extended it (the API's date form). */
  expiresAt?: string | number[] | null;
  /** One of the caller's favourites. */
  favourite?: boolean;
  /** Who uploaded it; null for captures from before uploaders were recorded. */
  uploadedBy?: string | null;
}

type Membership = { networkId: string; networkName: string };
export type CaptureFilter = 'all' | 'favourites' | 'expiring' | 'kept' | 'failed';

const SEARCH_DELAY_MS = 300;

/** "2 hours", "40 minutes": how long until a capture is deleted. */
function expiresIn(ms: number): string {
  const mins = Math.max(1, Math.round(ms / 60000));
  if (mins < 60) return `${mins} minute${mins === 1 ? '' : 's'}`;
  const hours = Math.round(mins / 60);
  return `${hours} hour${hours === 1 ? '' : 's'}`;
}

function ago(ms: number, now: number): string {
  const mins = Math.max(0, Math.floor((now - ms) / 60000));
  if (mins < 1) return 'just now';
  if (mins < 60) return `${mins} min ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours} h ago`;
  return formatDate(ms, { year: false });
}

/**
 * The query for a chip: the files endpoint's filters, built from what the page knows (which
 * captures are kept with a network, how long captures are kept).
 */
export function filterParams(
  filter: CaptureFilter,
  ctx: { keptIds: string[]; retentionHours: number | null; now: number }
): Record<string, unknown> | null {
  switch (filter) {
    case 'all':
      return {};
    case 'favourites':
      return { favourite: true };
    case 'kept':
      return {
        fileIds: ctx.keptIds.length ? ctx.keptIds : ['00000000-0000-0000-0000-000000000000'],
      };
    case 'failed':
      return { status: ['FAILED'] };
    case 'expiring':
      if (!ctx.retentionHours) return null;
      // Deleted within the next two hours, by its own deletion time or the retention window; the
      // server leaves out the ones kept forever.
      return {
        source: 'ANALYSIS',
        status: ['COMPLETED'],
        excludeFileIds: ctx.keptIds,
        expiringBefore: ctx.now + EXPIRING_WITHIN_MS,
      };
  }
}

const FILTER_LABELS: Record<CaptureFilter, string> = {
  all: 'All',
  favourites: 'Favourites',
  expiring: 'Expiring soon',
  kept: 'Kept with a network',
  failed: 'Failed',
};

interface FileListProps {
  /** Rows per page to start with; the home page shows a short list. */
  defaultPageSize?: number;
}

/**
 * Your captures (All uploads A, in the home page): search, status chips, one row per capture
 * with its status and notes, and a selection bar for Compare, Merge and Delete.
 */
export const FileList = ({ defaultPageSize = 25 }: FileListProps = {}) => {
  const navigate = useNavigate();
  const [files, setFiles] = useState<FileMetadata[]>([]);
  const [loading, setLoading] = useState(true);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(defaultPageSize);
  const [totalItems, setTotalItems] = useState(0);
  const [totalPages, setTotalPages] = useState(0);
  const [search, setSearch] = useState('');
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<CaptureFilter>('all');
  const [showMonitor, setShowMonitor] = useState(false);
  const [counts, setCounts] = useState<Partial<Record<CaptureFilter, number>>>({});

  // What the statuses need beyond the page itself. Each is optional: without it the list shows less.
  const [retentionHours, setRetentionHours] = useState<number | null>(null);
  const [memberships, setMemberships] = useState<Map<string, Membership[]>>(new Map());
  const [staleIds, setStaleIds] = useState<Set<string>>(new Set());
  const [now, setNow] = useState(() => Date.now());

  // Selection survives paging: remember each picked capture's name for the merge name.
  const [selected, setSelected] = useState<Map<string, string>>(new Map());
  const [pendingDelete, setPendingDelete] = useState<FileMetadata[] | null>(null);
  // Roles (#915): what the caller may do to captures. Controls they can't use stay visible, greyed.
  const me = useMe();
  const upload = usePermission('UPLOAD_CAPTURES');
  const keep = usePermission('KEEP_CAPTURES');
  const deleteOwn = usePermission('DELETE_OWN_CAPTURES');
  const deleteAny = usePermission('DELETE_ANY_CAPTURES');
  /** Whether the caller may delete this capture: anyone's, or their own (one with a recorded uploader). */
  const canDelete = (f: FileMetadata) =>
    deleteAny.allowed || (deleteOwn.allowed && !!f.uploadedBy && f.uploadedBy === me?.username);
  const [showMerge, setShowMerge] = useState(false);
  const [mergeName, setMergeName] = useState('');
  const [merging, setMerging] = useState(false);
  const [mergeError, setMergeError] = useState<string | null>(null);

  useEffect(() => {
    const t = setTimeout(() => {
      setQuery(search.trim());
      setPage(1);
    }, SEARCH_DELAY_MS);
    return () => clearTimeout(t);
  }, [search]);

  useEffect(() => {
    apiClient
      .get<{ fileRetentionHours?: number }>(API_ENDPOINTS.SYSTEM_LIMITS)
      .then(r => setRetentionHours(r.data.fileRetentionHours ?? null))
      .catch(() => {});
    apiClient
      .get<(Membership & { fileId: string })[]>(API_ENDPOINTS.NETWORK_MEMBERSHIPS)
      .then(r => {
        const m = new Map<string, Membership[]>();
        for (const x of r.data) m.set(x.fileId, [...(m.get(x.fileId) ?? []), x]);
        setMemberships(m);
      })
      .catch(() => {});
    apiClient
      .get<string[]>(API_ENDPOINTS.STALE_CAPTURES)
      .then(r => setStaleIds(new Set(r.data)))
      .catch(() => {});
  }, []);

  const keptIds = useMemo(() => [...memberships.keys()], [memberships]);
  const pageSizeOptions = useMemo(
    () => [...new Set([defaultPageSize, 10, 25, 50, 100])].sort((a, b) => a - b),
    [defaultPageSize]
  );

  // The shared part of every query: name search and the monitor-uploads toggle.
  const baseParams = useCallback(
    (f: CaptureFilter): Record<string, unknown> | null => {
      const p = filterParams(f, { keptIds, retentionHours, now: Date.now() });
      if (p == null) return null;
      return {
        ...(showMonitor || f === 'kept' || 'source' in p ? {} : { source: 'ANALYSIS' }),
        ...(query ? { search: query } : {}),
        ...p,
      };
    },
    [keptIds, retentionHours, query, showMonitor]
  );

  const fetchFiles = useCallback(async () => {
    const params = baseParams(filter);
    if (params == null) {
      setFiles([]);
      setTotalItems(0);
      setTotalPages(0);
      setLoading(false);
      return;
    }
    try {
      const res = await apiClient.get(API_ENDPOINTS.FILES_LIST, {
        params: { sort: 'uploadedAt,desc', page, pageSize, ...params },
        paramsSerializer: { indexes: null },
      });
      setFiles(res.data.data ?? []);
      setTotalItems(res.data.total ?? 0);
      setTotalPages(res.data.totalPages ?? 0);
      setNow(Date.now());
    } catch (err) {
      console.error('Failed to fetch files:', err);
    } finally {
      setLoading(false);
    }
  }, [baseParams, filter, page, pageSize]);

  useEffect(() => {
    fetchFiles();
  }, [fetchFiles]);

  // How many each chip would show, with the same search and toggle.
  useEffect(() => {
    let alive = true;
    const keys: CaptureFilter[] = ['all', 'favourites', 'expiring', 'kept', 'failed'];
    Promise.all(
      keys.map(async k => {
        const params = baseParams(k);
        if (params == null) return [k, 0] as const;
        try {
          const res = await apiClient.get(API_ENDPOINTS.FILES_LIST, {
            params: { page: 1, pageSize: 1, ...params },
            paramsSerializer: { indexes: null },
          });
          return [k, res.data.total ?? 0] as const;
        } catch {
          return [k, undefined] as const;
        }
      })
    ).then(rows => {
      if (alive) setCounts(Object.fromEntries(rows.filter(([, n]) => n != null)));
    });
    return () => {
      alive = false;
    };
  }, [baseParams, files]);

  const toggle = (f: FileMetadata) =>
    setSelected(prev => {
      const next = new Map(prev);
      if (next.has(f.fileId)) next.delete(f.fileId);
      else next.set(f.fileId, f.fileName);
      return next;
    });
  const [keepError, setKeepError] = useState<string | null>(null);
  // Star or unstar, shown at once and undone if the server says no.
  const setFavourite = async (f: FileMetadata, on: boolean) => {
    setFiles(prev => prev.map(x => (x.fileId === f.fileId ? { ...x, favourite: on } : x)));
    try {
      await captureKeepService.setFavourite(f.fileId, on);
      if (filter === 'favourites' && !on) fetchFiles();
      else setCounts(c => ({ ...c, favourites: (c.favourites ?? 0) + (on ? 1 : -1) }));
    } catch {
      setFiles(prev => prev.map(x => (x.fileId === f.fileId ? { ...x, favourite: !on } : x)));
      setKeepError(`Couldn't ${on ? 'favourite' : 'unfavourite'} ${f.fileName}.`);
    }
  };
  const changeExpiry = async (
    f: FileMetadata,
    change: { keepForever: boolean; expiresAt?: number | null }
  ) => {
    setKeepError(null);
    try {
      await captureKeepService.setExpiry(f.fileId, change);
      fetchFiles();
    } catch {
      setKeepError(`Couldn't change when ${f.fileName} is deleted.`);
    }
  };
  const pageIds = files.map(f => f.fileId);
  const allOnPage = pageIds.length > 0 && pageIds.every(id => selected.has(id));
  const toggleAllOnPage = () =>
    setSelected(prev => {
      const next = new Map(prev);
      if (allOnPage) pageIds.forEach(id => next.delete(id));
      else files.forEach(f => next.set(f.fileId, f.fileName));
      return next;
    });

  const autoMergeName = () => {
    const names = [...selected.values()];
    const parts = names.slice(0, 3).map(n => n.replace(/\.[^.]+$/, '').slice(0, 20));
    return `merged_${parts.join('+')}${names.length > 3 ? `+${names.length - 3}_more` : ''}`;
  };

  const doMerge = async () => {
    setMergeError(null);
    setMerging(true);
    try {
      const name = mergeName.trim() || autoMergeName();
      const res = await apiClient.post(API_ENDPOINTS.FILES_MERGE, {
        fileIds: [...selected.keys()],
        mergedFileName: name.endsWith('.pcap') ? name : `${name}.pcap`,
      });
      setSelected(new Map());
      setShowMerge(false);
      navigate(`/analysis/${res.data.fileId}`);
    } catch (err) {
      setMergeError(
        isAxiosError(err) && err.response?.data?.message
          ? err.response.data.message
          : 'Couldn’t merge the captures. Try again.'
      );
    } finally {
      setMerging(false);
    }
  };

  const doDelete = async () => {
    if (!pendingDelete) return;
    const results = await Promise.allSettled(
      pendingDelete.map(f => apiClient.delete(API_ENDPOINTS.FILE_DELETE(f.fileId)))
    );
    // A capture the caller may not delete (someone else's) is refused: say so, with the reason.
    const refused = results.flatMap(r =>
      r.status === 'rejected' && isAxiosError(r.reason) && r.reason.response?.status === 403
        ? [String(r.reason.response?.data?.message ?? "Your roles don't allow deleting it.")]
        : []
    );
    if (refused.length > 0) {
      setKeepError(`Couldn't delete ${refused.length} of ${pendingDelete.length}: ${refused[0]}`);
    }
    setSelected(prev => {
      const next = new Map(prev);
      pendingDelete.forEach(f => next.delete(f.fileId));
      return next;
    });
    setPendingDelete(null);
    if (pendingDelete.length >= files.length && page === totalPages && page > 1)
      setPage(p => p - 1);
    else fetchFiles();
  };

  const selectedCount = selected.size;

  return (
    <section className="captures-card" aria-labelledby="captures-title">
      <div className="captures-head">
        <h2 id="captures-title" className="captures-title">
          Your captures
        </h2>
        {counts.all != null && (
          <span className="captures-count text-[0.78rem] text-(--tp-text-muted)">{counts.all}</span>
        )}
        <Input
          type="search"
          className="h-8 text-sm captures-search"
          placeholder="Search by name"
          aria-label="Search captures"
          value={search}
          onChange={e => setSearch(e.target.value)}
        />
      </div>
      <div className="captures-filters flex items-center flex-wrap gap-y-2 gap-x-3 pt-0 px-4.5 pb-3">
        <div role="group" aria-label="Show" className="flex flex-wrap gap-2">
          {(Object.keys(FILTER_LABELS) as CaptureFilter[]).map(k => (
            <button
              key={k}
              type="button"
              className={`captures-chip${filter === k ? ' active' : ''}`}
              aria-pressed={filter === k}
              onClick={() => {
                setFilter(k);
                setPage(1);
              }}
            >
              {FILTER_LABELS[k]}
              {counts[k] != null && ` ${counts[k]}`}
            </button>
          ))}
        </div>
        <Check
          type="checkbox"
          id="captures-show-monitor"
          className="captures-monitor"
          label="Show monitor uploads"
          checked={showMonitor}
          onChange={e => {
            setShowMonitor(e.target.checked);
            setPage(1);
          }}
        />
      </div>

      {keepError && (
        <Alert
          variant="warning"
          className="py-2 text-sm"
          onClose={() => setKeepError(null)}
          dismissible
        >
          {keepError}
        </Alert>
      )}

      {loading ? (
        <div className="text-center text-muted-foreground py-6">
          <Spinner animation="border" size="sm" className="mr-2" />
          Loading captures…
        </div>
      ) : files.length === 0 ? (
        <p className="text-center text-muted-foreground py-6 mb-0">
          {query || filter !== 'all'
            ? 'No captures match.'
            : 'No captures yet. Drop one in the panel to start.'}
        </p>
      ) : (
        <div className="overflow-x-auto">
          <table className="data-table align-middle mb-0 captures-table">
            <thead>
              <tr>
                <th scope="col" className="captures-check">
                  <Check
                    type="checkbox"
                    aria-label="Select all on this page"
                    checked={allOnPage}
                    onChange={toggleAllOnPage}
                  />
                </th>
                <th scope="col">Capture</th>
                <th scope="col" className="captures-status-col w-35">
                  Status
                </th>
                <th scope="col">
                  <span className="sr-only">Actions</span>
                </th>
              </tr>
            </thead>
            <tbody>
              {files.map(file => {
                const uploaded = parseDateTime(file.uploadedAt);
                const ctx = {
                  retentionHours,
                  keptWith: memberships.get(file.fileId) ?? [],
                  rulesChanged: staleIds.has(file.fileId),
                  now,
                };
                const sf = { ...file, uploadedAt: uploaded, expiresAt: ownExpiry(file.expiresAt) };
                const status = statusOf(sf, ctx);
                const notes = notesOf(sf, ctx);
                const expiry = expiresAt(sf, ctx);
                const isSel = selected.has(file.fileId);
                return (
                  <tr key={file.fileId} className={isSel ? 'captures-row-selected' : undefined}>
                    <td className="captures-check">
                      <Check
                        type="checkbox"
                        aria-label={`Select ${file.fileName}`}
                        checked={isSel}
                        onChange={() => toggle(file)}
                      />
                    </td>
                    <td>
                      <button
                        type="button"
                        className={`captures-star${file.favourite ? ' on' : ''}`}
                        aria-pressed={!!file.favourite}
                        aria-label={`${file.favourite ? 'Unfavourite' : 'Favourite'} ${file.fileName}`}
                        onClick={() => setFavourite(file, !file.favourite)}
                      >
                        <Icon
                          name={file.favourite ? 'bi-star-fill' : 'bi-star'}
                          aria-hidden="true"
                        />
                      </button>
                      <Link
                        to={`/analysis/${file.fileId}`}
                        className="captures-name font-semibold text-(--tp-text) no-underline wrap-anywhere hover:underline"
                      >
                        {file.fileName}
                      </Link>
                      <span
                        className={`captures-status-inline file-status file-status-${status.key}`}
                      >
                        <span className="file-status-dot" aria-hidden="true" />
                        {status.label}
                      </span>
                      <div className="captures-meta text-[0.78rem] text-(--tp-text-muted)">
                        {formatBytes(file.fileSize)}
                        {file.packetCount != null && (
                          <> · {file.packetCount.toLocaleString()} packets</>
                        )}
                        {' · '}
                        {ago(uploaded, now)}
                        <span
                          data-testid="capture-uploader"
                          className={
                            file.uploadedBy && file.uploadedBy !== SYSTEM_ACTOR
                              ? undefined
                              : 'text-muted-foreground'
                          }
                        >
                          {' · '}
                          {uploaderWords(file.uploadedBy)}
                        </span>
                      </div>
                      {notes.length > 0 && (
                        <div className="file-notes flex flex-wrap gap-y-1 gap-x-3 mt-0.5 text-[0.78rem]">
                          {notes.map(n =>
                            n.to ? (
                              <Link
                                key={n.key}
                                to={n.to}
                                className={`file-note${n.tone ? ` file-note-${n.tone}` : ''}`}
                              >
                                {n.label}
                              </Link>
                            ) : (
                              <span key={n.key} className="file-note">
                                {n.label}
                              </span>
                            )
                          )}
                        </div>
                      )}
                    </td>
                    <td className="captures-status-cell">
                      <span className={`file-status file-status-${status.key}`}>
                        <span className="file-status-dot" aria-hidden="true" />
                        {status.label}
                      </span>
                      {status.key === 'expiring' && expiry != null && (
                        <div className="captures-meta text-[0.78rem] text-(--tp-text-muted)">
                          deleted in {expiresIn(expiry - now)}
                        </div>
                      )}
                    </td>
                    <td className="text-right whitespace-nowrap">
                      {/* The capture's name opens it; a button here only when there's something else to do. */}
                      {status.key === 'expiring' && keep.allowed && (
                        <Button
                          variant="outline"
                          size="sm"
                          onClick={() =>
                            changeExpiry(file, {
                              keepForever: false,
                              expiresAt: extendedTo(expiry, 7, now),
                            })
                          }
                        >
                          Keep 7 days longer
                        </Button>
                      )}
                      <DropdownMenu>
                        <DropdownMenuTrigger asChild>
                          <Button
                            variant="outline"
                            size="sm"
                            className="captures-more"
                            id={`capture-more-${file.fileId}`}
                            aria-label={`More for ${file.fileName}`}
                          >
                            <EllipsisIcon aria-hidden="true" />
                          </Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end">
                          <DropdownMenuItem asChild>
                            <Link to={`/analysis/${file.fileId}`}>Open</Link>
                          </DropdownMenuItem>
                          <DropdownMenuItem asChild disabled={!upload.allowed}>
                            <Link to={`/analysis/${file.fileId}/file`}>Re-analyse…</Link>
                          </DropdownMenuItem>
                          {keep.allowed &&
                            file.source !== 'MONITOR' &&
                            (memberships.get(file.fileId) ?? []).length === 0 &&
                            retentionHours != null &&
                            retentionHours > 0 && (
                              <>
                                <DropdownMenuSeparator />
                                {file.keepForever ? (
                                  <DropdownMenuItem
                                    onSelect={() => changeExpiry(file, { keepForever: false })}
                                  >
                                    Let it expire
                                  </DropdownMenuItem>
                                ) : (
                                  <>
                                    {EXTEND_DAYS.map(d => (
                                      <DropdownMenuItem
                                        key={d}
                                        onSelect={() =>
                                          changeExpiry(file, {
                                            keepForever: false,
                                            expiresAt: extendedTo(expiry, d, now),
                                          })
                                        }
                                      >
                                        Keep {d} {d === 1 ? 'day' : 'days'} longer
                                      </DropdownMenuItem>
                                    ))}
                                    <DropdownMenuItem
                                      onSelect={() => changeExpiry(file, { keepForever: true })}
                                    >
                                      Keep forever
                                    </DropdownMenuItem>
                                  </>
                                )}
                              </>
                            )}
                          <DropdownMenuSeparator />
                          <DropdownMenuItem
                            className={cn(
                              'flex-col items-start gap-0.5',
                              canDelete(file) && 'text-destructive'
                            )}
                            disabled={!canDelete(file)}
                            onSelect={() => setPendingDelete([file])}
                          >
                            Delete
                            {!canDelete(file) && (
                              <span className="block text-sm text-muted-foreground">
                                {file.uploadedBy && file.uploadedBy !== me?.username
                                  ? `Uploaded by ${file.uploadedBy}: your roles can't delete it`
                                  : "Your roles can't delete it"}
                              </span>
                            )}
                          </DropdownMenuItem>
                        </DropdownMenuContent>
                      </DropdownMenu>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {selectedCount > 0 && (
        <div className="captures-selection" role="region" aria-label="Selected captures">
          <b>{selectedCount} selected</b>
          <Button
            size="sm"
            disabled={selectedCount < 2}
            onClick={() => navigate(`/compare?files=${[...selected.keys()].join(',')}`)}
          >
            Compare
          </Button>
          <Button
            variant="outline"
            size="sm"
            className="border-white/50 bg-transparent text-white hover:bg-white/10 hover:text-white"
            disabled={selectedCount < 2 || !upload.allowed}
            onClick={() => {
              setMergeName(autoMergeName());
              setShowMerge(true);
            }}
          >
            Merge into one
          </Button>
          <PermissionLock action="UPLOAD_CAPTURES" className="text-white" />
          <Button
            variant="outline"
            size="sm"
            className="text-destructive captures-delete-selected"
            disabled={!deleteOwn.allowed && !deleteAny.allowed}
            onClick={() =>
              setPendingDelete(
                [...selected.entries()].map(
                  ([fileId, fileName]) => ({ fileId, fileName }) as FileMetadata
                )
              )
            }
          >
            Delete {selectedCount}
          </Button>
          {selectedCount < 2 && (
            <span className="text-sm opacity-75">Pick two or more to compare or merge.</span>
          )}
          <button
            type="button"
            className="captures-clear ml-auto border-0 bg-none text-[#d1d5db] text-[0.85rem]"
            onClick={() => setSelected(new Map())}
          >
            Clear
          </button>
        </div>
      )}

      {/* Shown while any page size would split the list, not just the current one: picking 100 for
          60 captures must still leave the menu to pick a smaller size again. */}
      {totalItems > Math.min(...pageSizeOptions) && (
        <div className="captures-foot py-2 px-4.5 border-t border-t-(--tp-border)">
          <Pagination
            currentPage={page}
            totalPages={totalPages}
            totalItems={totalItems}
            pageSize={pageSize}
            pageSizeOptions={pageSizeOptions}
            onPageChange={setPage}
            onPageSizeChange={size => {
              setPageSize(size);
              setPage(1);
            }}
          />
        </div>
      )}

      <Dialog
        open={!!pendingDelete}
        onOpenChange={open => {
          if (!open) setPendingDelete(null);
        }}
      >
        <DialogContent aria-describedby={undefined}>
          <DialogHeader>
            <DialogTitle>
              Delete{' '}
              {pendingDelete && pendingDelete.length > 1
                ? `${pendingDelete.length} captures`
                : 'capture'}
            </DialogTitle>
          </DialogHeader>
          <div>
            {pendingDelete?.length === 1 ? (
              <p className="mb-0">
                Delete <strong>{pendingDelete[0].fileName}</strong> and its analysis?
              </p>
            ) : (
              <p className="mb-0">
                Delete these {pendingDelete?.length} captures and their analyses? A capture kept
                with a network leaves that network too.
              </p>
            )}
          </div>
          <DialogFooter>
            <Button variant="outline" type="button" onClick={() => setPendingDelete(null)}>
              Cancel
            </Button>
            <Button variant="destructive" type="button" onClick={doDelete}>
              Delete
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <SideDrawer
        show={showMerge}
        onHide={() => !merging && setShowMerge(false)}
        closable={!merging}
        title={<>Merge {selectedCount} captures into one</>}
        titleId="merge-captures-title"
        footer={
          <>
            <Button
              variant="outline"
              type="button"
              onClick={() => setShowMerge(false)}
              disabled={merging}
            >
              Cancel
            </Button>
            <Button type="button" onClick={doMerge} disabled={merging || !mergeName.trim()}>
              {merging && <Spinner animation="border" size="sm" className="mr-2" />}
              Merge and analyse
            </Button>
          </>
        }
      >
        {mergeError && (
          <Alert variant="danger" className="py-2">
            {mergeError}
          </Alert>
        )}
        <p className="text-sm text-muted-foreground">
          The packets of all of them go into one new capture, which is then analysed. The originals
          stay as they are. To look at them side by side instead, use Compare.
        </p>
        <Label htmlFor="merge-name">Name</Label>
        <div className="tp-input-group">
          <Input
            id="merge-name"
            value={mergeName}
            onChange={e => setMergeName(e.target.value)}
            disabled={merging}
          />
          <span className="tp-input-group-text">.pcap</span>
        </div>
      </SideDrawer>
    </section>
  );
};
