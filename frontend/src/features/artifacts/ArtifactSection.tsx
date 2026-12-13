import { useEffect, useState, type ReactNode } from 'react';
import { Table } from '@govtechsg/sgds-react';
import { Spinner } from '@components/common/Spinner/Spinner';
import { Pagination } from '@components/common/Pagination/Pagination';
import { ScrollableTable } from '@components/common/ScrollableTable';
import { formatNumber } from '@/utils/formatters';
import {
  artifactsService,
  type ArtifactRow,
  type ArtifactSectionKey,
} from './artifactsService';

/** One column of a section's table. */
export interface ArtifactColumn<K extends ArtifactSectionKey> {
  header: string;
  cell: (row: ArtifactRow<K>) => ReactNode;
  /** Right-aligned numbers. */
  numeric?: boolean;
}

interface Props<K extends ArtifactSectionKey> {
  fileId: string;
  section: K;
  columns: ArtifactColumn<K>[];
  /** What the search box matches, e.g. "Search names". */
  searchLabel: string;
  /** Shown when the capture has none at all (not when a search matches none). */
  emptyText: string;
  /** "website" / "websites", for the count line. */
  noun: [string, string];
}

const PAGE_SIZES = [25, 50, 100, 200];

/** A searchable, paginated table of one artifact section, the most-seen first (#1528). */
export function ArtifactSection<K extends ArtifactSectionKey>({
  fileId,
  section,
  columns,
  searchLabel,
  emptyText,
  noun,
}: Props<K>) {
  const [query, setQuery] = useState('');
  const [debounced, setDebounced] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  // What the last finished request returned, and for which request: the section is loading
  // while that isn't the one on screen, so nothing is set synchronously in the effect.
  const [loaded, setLoaded] = useState<{
    key: string;
    rows: ArtifactRow<K>[];
    total: number;
    totalPages: number;
    error: string | null;
  } | null>(null);
  const key = `${fileId}|${section}|${debounced}|${page}|${pageSize}`;

  useEffect(() => {
    const t = setTimeout(() => {
      setDebounced(query.trim());
      setPage(1);
    }, 300);
    return () => clearTimeout(t);
  }, [query]);

  useEffect(() => {
    let cancelled = false;
    artifactsService
      .section(fileId, section, { q: debounced, page, pageSize })
      .then(res => {
        if (!cancelled)
          setLoaded({
            key,
            rows: (res.data ?? []) as ArtifactRow<K>[],
            total: res.total ?? 0,
            totalPages: res.totalPages ?? 0,
            error: null,
          });
      })
      .catch(() => {
        if (!cancelled)
          setLoaded(prev => ({
            key,
            rows: prev?.rows ?? [],
            total: prev?.total ?? 0,
            totalPages: prev?.totalPages ?? 0,
            error: 'Could not load this section. Try again in a moment.',
          }));
      });
    return () => {
      cancelled = true;
    };
  }, [fileId, section, debounced, page, pageSize, key]);

  const loading = loaded?.key !== key;
  const rows = loaded?.rows ?? [];
  const total = loaded?.total ?? 0;
  const totalPages = loaded?.totalPages ?? 0;
  const error = loading ? null : (loaded?.error ?? null);
  const searching = debounced !== '';
  return (
    <div className="d-flex flex-column gap-2" data-testid={`artifact-section-${section}`}>
      <div className="d-flex flex-wrap align-items-center gap-2">
        <input
          type="search"
          className="form-control form-control-sm tp-compact-search"
          style={{ maxWidth: 320 }}
          placeholder={searchLabel}
          aria-label={searchLabel}
          value={query}
          onChange={e => setQuery(e.target.value)}
        />
        <span className="small text-muted ms-auto" aria-live="polite">
          {loading
            ? ''
            : `${formatNumber(total)} ${total === 1 ? noun[0] : noun[1]}${searching ? ' match' : ''}`}
        </span>
      </div>
      {error && <p className="small text-danger mb-0">{error}</p>}
      {loading && rows.length === 0 ? (
        <div className="d-flex align-items-center gap-2 text-muted small py-4">
          <Spinner size="sm" /> Loading…
        </div>
      ) : !error && rows.length === 0 ? (
        <p className="text-muted small py-3 mb-0">
          {searching ? `Nothing matches “${debounced}”.` : emptyText}
        </p>
      ) : (
        <ScrollableTable>
          <Table size="sm" hover className="mb-0 small align-middle" style={{ opacity: loading ? 0.6 : 1 }}>
            <thead>
              <tr>
                {columns.map(c => (
                  <th key={c.header} className={c.numeric ? 'text-end' : undefined} scope="col">
                    {c.header}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row, i) => (
                <tr key={i}>
                  {columns.map(c => (
                    <td key={c.header} className={c.numeric ? 'text-end font-monospace' : undefined}>
                      {c.cell(row)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </Table>
        </ScrollableTable>
      )}
      {totalPages > 1 && (
        <Pagination
          currentPage={page}
          totalPages={totalPages}
          totalItems={total}
          pageSize={pageSize}
          onPageChange={setPage}
          onPageSizeChange={size => {
            setPageSize(size);
            setPage(1);
          }}
          pageSizeOptions={PAGE_SIZES}
        />
      )}
    </div>
  );
}
