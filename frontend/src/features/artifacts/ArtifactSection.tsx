import { useEffect, useState, type ReactNode } from 'react';
import { Input } from '@/components/ui/input';
import { Spinner } from '@components/common/Spinner/Spinner';
import { Pagination } from '@components/common/Pagination/Pagination';
import { ScrollableTable } from '@components/common/ScrollableTable';
import { formatNumber } from '@/utils/formatters';
import { artifactsService, type ArtifactRow, type ArtifactSectionKey } from './artifactsService';
import { InboxIcon, SearchIcon } from 'lucide-react';

/** One column of a table of rows. */
export interface TableColumn<Row> {
  header: string;
  cell: (row: Row) => ReactNode;
  /** Right-aligned numbers. */
  numeric?: boolean;
}

/** One column of a capture section's table. */
export type ArtifactColumn<K extends ArtifactSectionKey> = TableColumn<ArtifactRow<K>>;

/** One page of rows, as the paged artifact endpoints return it. */
export interface RowPage<Row> {
  data?: Row[];
  total?: number;
  totalPages?: number;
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
  /**
   * A row's identity, for rows that hold state (a revealed password): without it a row is its
   * position, and a new page would show one row's state beside another's data.
   */
  rowKey?: (row: ArtifactRow<K>) => string | number;
}

const PAGE_SIZES = [25, 50, 100, 200];

/**
 * The body of one artifact section's pane (#1528): a search strip, the table edge to edge, and
 * the pager in a footer strip. Searchable and paginated, the most-seen first. The pane (heading,
 * count, "How it's measured") is the Artifacts page's.
 */
export function ArtifactSection<K extends ArtifactSectionKey>({
  fileId,
  section,
  columns,
  searchLabel,
  emptyText,
  noun,
  rowKey,
}: Props<K>) {
  return (
    <ArtifactTable<ArtifactRow<K>>
      testId={`artifact-section-${section}`}
      sourceKey={`${fileId}|${section}`}
      fetchPage={p =>
        artifactsService.section(fileId, section, p) as Promise<RowPage<ArtifactRow<K>>>
      }
      columns={columns}
      searchLabel={searchLabel}
      emptyText={emptyText}
      noun={noun}
      rowKey={rowKey}
    />
  );
}

interface TableProps<Row> {
  /** For tests: the section's test id. */
  testId: string;
  /**
   * What the rows come from (a capture's section, a network's section and filter): a change starts
   * the table fresh on page 1.
   */
  sourceKey: string;
  fetchPage: (p: { q?: string; page: number; pageSize: number }) => Promise<RowPage<Row>>;
  columns: TableColumn<Row>[];
  searchLabel: string;
  emptyText: string;
  noun: [string, string];
  rowKey?: (row: Row) => string | number;
  /** Controls placed in the toolbar, after the search box (a filter toggle). */
  toolbarExtra?: ReactNode;
}

/**
 * A searchable, paginated table of artifact rows, fetched a page at a time: the body of an
 * Artifacts pane, for a capture's section or a network's (#1536).
 */
export function ArtifactTable<Row>({
  testId,
  sourceKey,
  fetchPage,
  columns,
  searchLabel,
  emptyText,
  noun,
  rowKey,
  toolbarExtra,
}: TableProps<Row>) {
  const [query, setQuery] = useState('');
  const [debounced, setDebounced] = useState('');
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(50);
  // A new source (another section, the "new only" filter) starts again on page 1.
  const [source, setSource] = useState(sourceKey);
  if (source !== sourceKey) {
    setSource(sourceKey);
    setPage(1);
  }
  // What the last finished request returned, and for which request: the section is loading
  // while that isn't the one on screen, so nothing is set synchronously in the effect.
  const [loaded, setLoaded] = useState<{
    key: string;
    rows: Row[];
    total: number;
    totalPages: number;
    error: string | null;
  } | null>(null);
  const key = `${sourceKey}|${debounced}|${page}|${pageSize}`;

  useEffect(() => {
    const t = setTimeout(() => {
      setDebounced(query.trim());
      setPage(1);
    }, 300);
    return () => clearTimeout(t);
  }, [query]);

  useEffect(() => {
    let cancelled = false;
    fetchPage({ q: debounced || undefined, page, pageSize })
      .then(res => {
        if (!cancelled)
          setLoaded({
            key,
            rows: res.data ?? [],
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
    // fetchPage is a fresh closure each render; the key holds everything it depends on.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);

  const loading = loaded?.key !== key;
  const rows = loaded?.rows ?? [];
  const total = loaded?.total ?? 0;
  const totalPages = loaded?.totalPages ?? 0;
  const error = loading ? null : (loaded?.error ?? null);
  const searching = debounced !== '';

  return (
    <div data-testid={testId}>
      <div className="artifacts-toolbar">
        <div className="tp-input-group tp-compact-search artifacts-search">
          <span className="tp-input-group-text">
            <SearchIcon aria-hidden="true" />
          </span>
          <Input
            type="search"
            placeholder={searchLabel}
            aria-label={searchLabel}
            value={query}
            onChange={e => setQuery(e.target.value)}
          />
        </div>
        {toolbarExtra}
        <span className="text-sm text-muted-foreground ml-auto" aria-live="polite">
          {loading
            ? ''
            : `${formatNumber(total)} ${total === 1 ? noun[0] : noun[1]}${searching ? ' match' : ''}`}
        </span>
      </div>
      {error && (
        <p className="text-sm text-destructive artifacts-error pt-2.5 px-4 pb-0 mb-0">{error}</p>
      )}
      {loading && rows.length === 0 ? (
        <div className="artifacts-empty">
          <Spinner size="sm" /> Loading…
        </div>
      ) : !error && rows.length === 0 ? (
        <div className="artifacts-empty">
          <InboxIcon aria-hidden="true" className="text-4xl block mx-auto mb-2" />
          {searching ? `Nothing matches “${debounced}”.` : emptyText}
        </div>
      ) : rows.length > 0 ? (
        <ScrollableTable>
          <table
            className="data-table data-table-hover mb-0 artifacts-table"
            style={{ opacity: loading ? 0.6 : 1 }}
          >
            <thead>
              <tr>
                {columns.map(c => (
                  <th key={c.header} className={c.numeric ? 'text-right' : undefined} scope="col">
                    {c.header}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {rows.map((row, i) => (
                <tr key={rowKey ? rowKey(row) : i}>
                  {columns.map(c => (
                    <td key={c.header} className={c.numeric ? 'text-right' : undefined}>
                      {c.cell(row)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </ScrollableTable>
      ) : null}
      {totalPages > 1 && (
        <div className="artifacts-foot">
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
        </div>
      )}
    </div>
  );
}
