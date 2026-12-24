import { useState, useEffect, useCallback, useMemo } from 'react';
import { useOutletContext, useNavigate } from 'react-router-dom';
import type { AnalysisData } from '@/types';
import {
  getExtractedFiles,
  getExtractionWarnings,
  getDownloadUrl,
  getPreviewUrl,
  renderableKind,
  type ExtractedFile,
  type ExtractionWarnings,
} from '@features/extractedFiles/services/extractedFilesService';
import { Pagination } from '@components/common/Pagination/Pagination';
import { ArtifactPane } from '@/features/artifacts/ArtifactPane';
import { Spinner } from '@components/common/Spinner/Spinner';
import { ScrollableTable } from '@components/common/ScrollableTable';
import { PillSectionHeader } from '@components/common/PillSectionHeader/PillSectionHeader';
import { Button } from '@/components/ui/button';
import { Badge, badgeVariants } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogFooter,
} from '@/components/ui/dialog';
import { PermissionLock } from '@components/common/PermissionLock';
import { usePermission } from '@/features/me/useMe';
import { RenderedViewDrawer } from '@components/extractedFiles/RenderedViewDrawer/RenderedViewDrawer';
import { SideDrawer, FilterDrawerFooter, FilterPillCount } from '@components/common/SideDrawer';
import { Alert } from '@components/common/Alert';
import { formatBytes } from '@/utils/formatters';
import '@components/conversation/ConversationFilterPanel/ConversationFilterPanel.css';
import { cn } from '@/lib/utils';
import {
  AppWindowIcon,
  BanIcon,
  CheckIcon,
  CirclePlayIcon,
  ClipboardIcon,
  DownloadIcon,
  FunnelIcon,
  HourglassIcon,
  InboxIcon,
  OctagonAlertIcon,
  OctagonXIcon,
  SearchIcon,
  ShieldAlertIcon,
  TriangleAlertIcon,
} from 'lucide-react';
import { Icon } from '@components/common/Icon';

interface AnalysisOutletContext {
  data: AnalysisData;
  fileId: string;
}

/** How often the tab checks whether extraction has finished (#1372). */
const EXTRACTION_POLL_MS = 3000;
/** How long it keeps checking before saying it's taking a while. */
const EXTRACTION_POLL_LIMIT_MS = 10 * 60 * 1000;

type SortField = 'filename' | 'mimeType' | 'fileSize' | 'extractionMethod';
type SortDir = 'asc' | 'desc';

/** How files are found, for the Files section's "How it's measured" popover, with the size limit. */
const FilesExplainer = ({ maxFileSizeMb }: { maxFileSizeMb?: number }) => (
  <>
    <p className="mb-2">Files are extracted from what carried them, then from raw streams:</p>
    <ul className="mb-4">
      <li>
        <strong>HTTP</strong> — tshark's <code>--export-objects http</code> exports HTTP objects
        from the capture, including GET response bodies, POST request bodies, and POST response
        bodies. This covers images, documents, HTML pages, scripts, ad-tracking payloads, and
        anything else transferred over HTTP. Use the <strong>MIME type</strong> column to identify
        what each entry actually is. Where the source TCP stream can be determined, a link to the
        originating conversation is shown.
      </li>
      <li>
        <strong>SMB</strong> — files copied over Windows shares, with their share and path.
      </li>
      <li>
        <strong>Email</strong> — each message as an <code>.eml</code> with its From, To and Subject,
        and each <strong>attachment</strong> as a file of its own.
      </li>
      <li>
        <strong>TFTP</strong> — transfers put back together from their blocks, with the file name
        the client asked for.
      </li>
      <li>
        <strong>Raw stream</strong> — for the other conversations, the TCP/UDP stream is
        reconstructed and scanned in a single pass using an Aho-Corasick automaton built from known
        file magic bytes. Candidate positions are then confirmed with Apache Tika's MIME detection.
        Any byte range matching a known file signature is extracted and stored with its detected
        MIME type.
      </li>
    </ul>
    <p className="mb-0">
      All extracted files are stored as raw bytes only — no execution or active-content rendering
      occurs. A safety disclaimer is shown before each download. Individual files larger than{' '}
      {maxFileSizeMb != null ? `${maxFileSizeMb} MB` : 'the configured limit'} are not stored; they
      appear in this list with a{' '}
      <Badge variant="warning" style={{ fontSize: '0.85em' }}>
        Too large
      </Badge>{' '}
      badge so you can see they were detected but skipped.
    </p>
  </>
);

/** Maps a MIME type to a Bootstrap icon class for the filename column. */
function mimeIcon(mimeType: string | null): string {
  if (!mimeType) return 'bi-file-earmark';
  if (mimeType.startsWith('image/')) return 'bi-file-earmark-image';
  if (mimeType === 'application/pdf') return 'bi-file-earmark-pdf';
  if (mimeType.includes('zip') || mimeType.includes('gzip') || mimeType.includes('compressed'))
    return 'bi-file-earmark-zip';
  if (mimeType.includes('msdownload') || mimeType.includes('dosexec') || mimeType.includes('elf'))
    return 'bi-file-earmark-binary';
  return 'bi-file-earmark';
}

/**
 * Returns the preview mode for a MIME type if the browser can play it natively, or null otherwise.
 * Only audio/video/image types that are universally supported without plugins are included.
 */
function nativePreviewMode(mimeType: string | null): 'audio' | 'video' | 'image' | null {
  if (!mimeType) return null;
  // Images — always natively renderable
  if (
    mimeType === 'image/jpeg' ||
    mimeType === 'image/png' ||
    mimeType === 'image/gif' ||
    mimeType === 'image/webp' ||
    mimeType === 'image/svg+xml'
  )
    return 'image';
  // Audio — widely supported
  if (
    mimeType === 'audio/mpeg' ||
    mimeType === 'audio/mp3' ||
    mimeType === 'audio/wav' ||
    mimeType === 'audio/ogg' ||
    mimeType === 'audio/flac' ||
    mimeType === 'audio/aac' ||
    mimeType === 'audio/webm' ||
    mimeType === 'audio/mp4'
  )
    return 'audio';
  // Video — widely supported
  if (mimeType === 'video/mp4' || mimeType === 'video/webm' || mimeType === 'video/ogg')
    return 'video';
  return null;
}

/** Renders a capped, comma-separated list of conversation links (by short id) for a warning. */
const ConvLinks = ({
  ids,
  fileId,
  navigate,
}: {
  ids: string[];
  fileId: string;
  navigate: ReturnType<typeof useNavigate>;
}) => {
  const MAX = 10;
  const shown = ids.slice(0, MAX);
  return (
    <>
      {shown.map((cid, i) => (
        <span key={cid}>
          <Button
            variant="link"
            size="sm"
            className="p-0 align-baseline font-mono"
            style={{ fontSize: 'inherit' }}
            onClick={() => navigate(`/analysis/${fileId}/conversations?highlight=${cid}`)}
          >
            {cid.slice(0, 8)}
          </Button>
          {i < shown.length - 1 ? ', ' : ''}
        </span>
      ))}
      {ids.length > MAX && <span> and {ids.length - MAX} more</span>}
    </>
  );
};

type StoredKey = 'stored' | 'skipped';
/** Stored, or detected but too large to keep. */
function storedOf(f: ExtractedFile): StoredKey {
  return f.skippedReason != null ? 'skipped' : 'stored';
}
function toggleIn<T>(list: T[], v: T): T[] {
  return list.includes(v) ? list.filter(x => x !== v) : [...list, v];
}

/** How each extraction method reads (#1483 added SMB, email, attachments and TFTP). */
const METHOD_LABEL: Record<string, string> = {
  tshark_http: 'HTTP',
  tshark_smb: 'SMB',
  tshark_imf: 'Email',
  email_attachment: 'Email attachment',
  tftp_reassembly: 'TFTP',
  magic_bytes: 'Raw stream',
};

/** Renders a coloured badge for the extraction method. */
function methodBadge(method: string | null) {
  if (method === 'magic_bytes') return <Badge variant="secondary">Raw stream</Badge>;
  if (method && METHOD_LABEL[method])
    return <Badge variant="primary">{METHOD_LABEL[method]}</Badge>;
  return <Badge variant="light">{method ?? '—'}</Badge>;
}

/** Returns a copy of `files` sorted by the given field/direction (unchanged when no field). */
function sortFiles(files: ExtractedFile[], by: SortField | '', dir: SortDir): ExtractedFile[] {
  if (!by) return files;
  return [...files].sort((a, b) => {
    let cmp = 0;
    if (by === 'filename') cmp = (a.filename ?? '').localeCompare(b.filename ?? '');
    else if (by === 'mimeType') cmp = (a.mimeType ?? '').localeCompare(b.mimeType ?? '');
    else if (by === 'fileSize') cmp = (a.fileSize ?? 0) - (b.fileSize ?? 0);
    else if (by === 'extractionMethod')
      cmp = (a.extractionMethod ?? '').localeCompare(b.extractionMethod ?? '');
    return dir === 'asc' ? cmp : -cmp;
  });
}

/** Renders a truncated SHA-256 with a click-to-copy button. */
const CopyHash = ({ hash }: { hash: string }) => {
  const [copied, setCopied] = useState(false);
  /** Copies the full hash to the clipboard and briefly shows a confirmation state. */
  const copy = useCallback(() => {
    navigator.clipboard.writeText(hash).then(() => {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    });
  }, [hash]);
  return (
    <span className="inline-flex items-center gap-1">
      <span className="font-mono text-muted-foreground" style={{ fontSize: '0.75em' }} title={hash}>
        {hash.substring(0, 8)}…{hash.substring(hash.length - 8)}
      </span>
      <Button
        variant="link"
        size="sm"
        className="p-0 text-muted-foreground"
        style={{ fontSize: '0.75em', lineHeight: 1 }}
        onClick={copy}
        title={copied ? 'Copied!' : 'Copy full hash'}
      >
        {copied ? (
          <CheckIcon aria-hidden="true" className="text-success" />
        ) : (
          <ClipboardIcon aria-hidden="true" />
        )}
      </Button>
    </span>
  );
};

/**
 * Extracted Files tab: lists files carved from a capture, with sorting, MIME filtering, inline
 * preview/download, and an "extraction may be incomplete" banner when any limit was hit.
 */
/** The Files section's heading, from the Artifacts tab's section list (one place for its text). */
export interface FilesPaneText {
  icon: string;
  title: string;
  blurb: string;
  source: string;
  measuredTitle: string;
}

export const ExtractedFilesPage = ({ pane }: { pane: FilesPaneText }) => {
  const { fileId } = useOutletContext<AnalysisOutletContext>();
  const navigate = useNavigate();
  const [files, setFiles] = useState<ExtractedFile[]>([]);
  const [warnings, setWarnings] = useState<ExtractionWarnings | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [pendingDownload, setPendingDownload] = useState<ExtractedFile | null>(null);
  const exportPackets = usePermission('EXPORT_PACKETS');
  const viewRendered = usePermission('VIEW_RENDERED_SESSIONS');
  const [renderedFile, setRenderedFile] = useState<ExtractedFile | null>(null);
  const [previewFile, setPreviewFile] = useState<ExtractedFile | null>(null);
  const [sortBy, setSortBy] = useState<SortField | ''>('');
  const [sortDir, setSortDir] = useState<SortDir>('asc');
  const [mimeTypeFilter, setMimeTypeFilter] = useState<string[]>([]);
  const [methodFilter, setMethodFilter] = useState<string[]>([]);
  const [storedFilter, setStoredFilter] = useState<StoredKey[]>([]);
  const [query, setQuery] = useState('');
  const [filterOpen, setFilterOpen] = useState(false);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSize] = useState(25);

  const allMimeTypes = useMemo(
    () => [...new Set(files.map(f => f.mimeType).filter((m): m is string => m !== null))].sort(),
    [files]
  );

  // Reset to the first page whenever the filter/sort changes the result set, so the current
  // page can't fall out of range when the list shrinks.
  useEffect(() => {
    setPage(1);
  }, [mimeTypeFilter, methodFilter, storedFilter, query, sortBy, sortDir, pageSize, fileId]);

  const [reload, setReload] = useState(0);
  useEffect(() => {
    setLoading(true);
    getExtractedFiles(fileId)
      .then(setFiles)
      .catch(err => setError(err?.message ?? 'Failed to load extracted files'))
      .finally(() => setLoading(false));
    // Warnings are non-critical — failure here should not block the file list.
    getExtractionWarnings(fileId)
      .then(setWarnings)
      .catch(() => setWarnings(null));
  }, [fileId, reload]);

  // Extraction runs after the analysis completes (#1372): while it's running, check back and
  // reload the list once it ends.
  const extracting = warnings?.status === 'RUNNING';
  const [slow, setSlow] = useState(false);
  useEffect(() => {
    if (!extracting) return;
    // Stop asking after a while: a huge capture can take this long, and a status that never ends
    // shouldn't keep every open tab polling.
    const started = Date.now();
    const timer = setInterval(() => {
      if (Date.now() - started > EXTRACTION_POLL_LIMIT_MS) {
        setSlow(true);
        clearInterval(timer);
        return;
      }
      getExtractionWarnings(fileId)
        .then(w => {
          if (w.status !== 'RUNNING') setReload(n => n + 1);
        })
        .catch(() => undefined);
    }, EXTRACTION_POLL_MS);
    return () => clearInterval(timer);
  }, [fileId, extracting]);

  /** Cycles a column's sort state on header click: asc → desc → unsorted. */
  const handleSort = (field: SortField) => {
    if (sortBy !== field) {
      setSortBy(field);
      setSortDir('asc');
    } else if (sortDir === 'asc') {
      setSortDir('desc');
    } else {
      setSortBy('');
      setSortDir('asc');
    }
  };

  /** A clickable table header cell that sorts by `field` and shows the current sort direction. */
  const SortableHeader = ({ field, label }: { field: SortField; label: string }) => {
    const isActive = sortBy === field;
    const icon = !isActive ? 'bi-arrow-down-up' : sortDir === 'asc' ? 'bi-sort-up' : 'bi-sort-down';
    return (
      <th
        onClick={() => handleSort(field)}
        style={{ cursor: 'pointer', userSelect: 'none', whiteSpace: 'nowrap' }}
      >
        {label}{' '}
        <Icon
          name={icon}
          className={cn('ml-1', !isActive && 'text-muted-foreground')}
          aria-hidden="true"
        />
      </th>
    );
  };

  /** Opens the safety-disclaimer modal before a file is downloaded. */
  const handleDownloadRequest = (file: ExtractedFile) => setPendingDownload(file);

  /** Performs the actual download of the pending file once the disclaimer is accepted. */
  const confirmDownload = () => {
    if (!pendingDownload) return;
    const url = getDownloadUrl(fileId, pendingDownload.id);
    const a = document.createElement('a');
    a.href = url;
    a.download = pendingDownload.filename ?? 'extracted-file';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setPendingDownload(null);
  };

  // Each drawer section narrows by its own field; the search box by name or hash.
  const q = query.trim().toLowerCase();
  const passes = (f: ExtractedFile, skip?: 'mime' | 'method' | 'stored') =>
    (skip === 'mime' ||
      mimeTypeFilter.length === 0 ||
      (f.mimeType !== null && mimeTypeFilter.includes(f.mimeType))) &&
    (skip === 'method' ||
      methodFilter.length === 0 ||
      methodFilter.includes(f.extractionMethod ?? '')) &&
    (skip === 'stored' || storedFilter.length === 0 || storedFilter.includes(storedOf(f))) &&
    (!q ||
      (f.filename ?? '').toLowerCase().includes(q) ||
      (f.sha256 ?? '').toLowerCase().includes(q) ||
      (f.sourceUrl ?? '').toLowerCase().includes(q) ||
      (f.sourceDetail ?? '').toLowerCase().includes(q));
  const filtered = files.filter(f => passes(f));
  const sorted = sortFiles(filtered, sortBy, sortDir);
  const activeFilterCount = mimeTypeFilter.length + methodFilter.length + storedFilter.length;
  // A chip's count: the files it would add, with every other section's choice applied.
  const countBy = <K extends string>(
    skip: 'mime' | 'method' | 'stored',
    key: (f: ExtractedFile) => K | null
  ) => {
    const m = new Map<K, number>();
    for (const f of files) {
      if (!passes(f, skip)) continue;
      const k = key(f);
      if (k != null) m.set(k, (m.get(k) ?? 0) + 1);
    }
    return m;
  };
  const mimeCounts = countBy('mime', f => f.mimeType);
  const methodCounts = countBy('method', f => f.extractionMethod);
  const storedCounts = countBy('stored', storedOf);
  const allMethods = [
    ...new Set(files.map(f => f.extractionMethod).filter((m): m is string => !!m)),
  ].sort();
  const clearFilters = () => {
    setMimeTypeFilter([]);
    setMethodFilter([]);
    setStoredFilter([]);
  };

  const totalPages = Math.ceil(sorted.length / pageSize);
  // Clamp during render so a shrunk list (e.g. after applying a filter) can't leave `page`
  // out of bounds — and thus the table briefly empty — before the reset effect runs.
  const currentPage = Math.min(page, Math.max(1, totalPages));
  const paginated = sorted.slice((currentPage - 1) * pageSize, currentPage * pageSize);
  // Keep the pager (and its page-size selector) reachable whenever the unpaged list would
  // exceed the smallest page-size option, so bumping the size to one page can't strand the user.
  const showPagination = sorted.length > 10;

  // Each note's condition, named once: the notes strip shows when any applies.
  const failed = warnings?.status === 'FAILED';
  const incomplete =
    warnings != null &&
    (warnings.matchLimitConversationIds.length > 0 ||
      warnings.conversationLimitSkippedCount > 0 ||
      warnings.sizeLimitFiles.length > 0);
  const hasNotes = !loading && !error && (extracting || failed || incomplete);

  return (
    <div>
      <ArtifactPane
        id="artifact-files"
        icon={pane.icon}
        title={pane.title}
        count={loading || error ? null : files.length}
        blurb={pane.blurb}
        source={pane.source}
        measured={<FilesExplainer maxFileSizeMb={warnings?.maxFileSizeMb} />}
        measuredTitle={pane.measuredTitle}
      >
        <div className="artifacts-toolbar">
          <div className="tp-input-group tp-compact-search artifacts-search">
            <span className="tp-input-group-text">
              <SearchIcon aria-hidden="true" />
            </span>
            <Input
              type="search"
              placeholder="Search name or SHA-256"
              aria-label="Search files by name or SHA-256"
              value={query}
              onChange={e => setQuery(e.target.value)}
            />
          </div>
          {files.length > 0 && (
            <Button
              variant="outline"
              size="sm"
              onClick={() => setFilterOpen(true)}
              aria-haspopup="dialog"
            >
              <FunnelIcon aria-hidden="true" className="mr-1" />
              Filters
              {activeFilterCount > 0 && (
                <Badge variant="primary" className="ml-2">
                  {activeFilterCount}
                </Badge>
              )}
            </Button>
          )}
          <span className="text-sm text-muted-foreground ml-auto" aria-live="polite">
            {loading || error
              ? ''
              : `${activeFilterCount > 0 || q ? `${sorted.length} of ` : ''}${files.length} file${files.length !== 1 ? 's' : ''}`}
          </span>
        </div>
        {hasNotes && (
          <div className="artifacts-notes">
            {extracting && (
              <Alert variant="info" className="mb-4 text-sm" data-testid="extraction-running">
                <HourglassIcon aria-hidden="true" className="mr-2" />
                Still extracting files from this capture. The rest of the analysis is ready; this
                list fills in when extraction finishes.
                {slow && ' This is taking a while; reload the page to check again.'}
              </Alert>
            )}
            {failed && (
              <Alert variant="danger" className="mb-4 text-sm" data-testid="extraction-failed">
                <OctagonXIcon aria-hidden="true" className="mr-2" />
                File extraction failed{warnings.error ? `: ${warnings.error}` : '.'} The rest of the
                analysis is complete. Re-run the analysis to try extracting again.
              </Alert>
            )}
            {warnings && incomplete && (
              <Alert variant="warning" className="mb-4">
                <Alert.Heading className="h6 mb-2">
                  <TriangleAlertIcon className="mr-2" aria-hidden="true" />
                  Extraction may be incomplete
                </Alert.Heading>
                <p className="mb-2 text-sm">
                  One or more extraction limits were reached for this capture, so some files may be
                  missing from the list below. Raise the relevant environment variable and re-run
                  the analysis to extract more. Conversation links are shown by short stream id.
                </p>
                <ul className="mb-0 text-sm">
                  {warnings.matchLimitConversationIds.length > 0 && (
                    <li>
                      <strong>{warnings.matchLimitConversationIds.length}</strong> raw stream(s) hit
                      the per-stream cap of <strong>{warnings.maxMatchesPerStream}</strong> file(s)
                      — additional embedded files may exist. Raise{' '}
                      <code>EXTRACTION_MAX_MATCHES_PER_STREAM</code>. Affected:{' '}
                      <ConvLinks
                        ids={warnings.matchLimitConversationIds}
                        fileId={fileId}
                        navigate={navigate}
                      />
                      .
                    </li>
                  )}
                  {warnings.conversationLimitSkippedCount > 0 && (
                    <li>
                      <strong>{warnings.conversationLimitSkippedCount}</strong> non-HTTP stream(s)
                      with detected files were not scanned (only the first{' '}
                      <strong>{warnings.maxStreamConversations}</strong> are). Raise{' '}
                      <code>EXTRACTION_MAX_STREAM_CONVERSATIONS</code>.
                      {warnings.conversationLimitSkippedIds.length > 0 && (
                        <>
                          {' '}
                          Skipped:{' '}
                          <ConvLinks
                            ids={warnings.conversationLimitSkippedIds}
                            fileId={fileId}
                            navigate={navigate}
                          />
                          .
                        </>
                      )}
                    </li>
                  )}
                  {warnings.sizeLimitFiles.length > 0 && (
                    <li>
                      <strong>{warnings.sizeLimitFiles.length}</strong> file(s) exceeded the{' '}
                      <strong>{warnings.maxFileSizeMb} MB</strong> per-file limit and were not
                      stored (shown with a “Too large” badge below). Raise{' '}
                      <code>EXTRACTION_MAX_FILE_SIZE_MB</code>.
                      <ul className="mb-0">
                        {warnings.sizeLimitFiles.slice(0, 10).map(f => (
                          <li key={f.id}>
                            <span className="font-mono">{f.filename ?? '(unnamed)'}</span>
                            {f.fileSize != null && <> ({formatBytes(f.fileSize)})</>}
                            {f.conversationId && (
                              <>
                                {' '}
                                —{' '}
                                <Button
                                  variant="link"
                                  size="sm"
                                  className="p-0 align-baseline"
                                  style={{ fontSize: 'inherit' }}
                                  onClick={() =>
                                    navigate(
                                      `/analysis/${fileId}/conversations?highlight=${f.conversationId}`
                                    )
                                  }
                                >
                                  view conversation
                                </Button>
                              </>
                            )}
                          </li>
                        ))}
                        {warnings.sizeLimitFiles.length > 10 && (
                          <li>and {warnings.sizeLimitFiles.length - 10} more</li>
                        )}
                      </ul>
                    </li>
                  )}
                </ul>
              </Alert>
            )}
          </div>
        )}
        {loading ? (
          <div className="artifacts-empty">
            <Spinner size="sm" /> Loading extracted files…
          </div>
        ) : error ? (
          <div className="artifacts-empty text-destructive" role="alert">
            <OctagonAlertIcon aria-hidden="true" className="text-4xl block mx-auto mb-2" />
            Failed to load extracted files: {error}
          </div>
        ) : sorted.length === 0 ? (
          <div className="artifacts-empty">
            <InboxIcon aria-hidden="true" className="text-4xl block mx-auto mb-2" />
            {activeFilterCount > 0 || q
              ? 'No files match.'
              : 'No files were extracted from this capture.'}
          </div>
        ) : (
          <ScrollableTable>
            <table className="data-table data-table-hover mb-0 artifacts-table">
              <thead>
                <tr>
                  <SortableHeader field="filename" label="Filename" />
                  <SortableHeader field="mimeType" label="MIME type" />
                  <SortableHeader field="fileSize" label="Size" />
                  <th>SHA-256</th>
                  <th>Conversation</th>
                  <SortableHeader field="extractionMethod" label="Method" />
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {paginated.map(file => {
                  const isSkipped = file.skippedReason != null;
                  return (
                    <tr key={file.id} className={isSkipped ? 'text-muted-foreground' : undefined}>
                      <td>
                        <Icon
                          name={mimeIcon(file.mimeType)}
                          className="mr-2 text-muted-foreground"
                          aria-hidden="true"
                        />
                        <span className="font-mono" style={{ fontSize: '0.85em' }}>
                          {file.filename ?? '(unnamed)'}
                        </span>
                        {file.scanVerdict === 'malicious' && (
                          <Badge variant="danger" className="ml-2" data-testid="file-malicious">
                            <ShieldAlertIcon aria-hidden="true" className="mr-1" />
                            Malicious
                          </Badge>
                        )}
                        {file.sourceUrl && (
                          <div
                            className="text-muted-foreground break-words font-mono"
                            style={{ fontSize: '0.75em' }}
                            data-testid="extracted-file-url"
                          >
                            from {file.sourceUrl}
                          </div>
                        )}
                        {file.sourceDetail && (
                          <div
                            className="text-muted-foreground break-words"
                            style={{ fontSize: '0.75em' }}
                            data-testid="extracted-file-detail"
                          >
                            {file.sourceDetail}
                          </div>
                        )}
                        {file.scanDetail && (
                          <div
                            className="text-destructive break-words"
                            style={{ fontSize: '0.75em' }}
                            data-testid="file-scan-detail"
                          >
                            {file.scanDetail}
                          </div>
                        )}
                      </td>
                      <td>
                        <span className="text-muted-foreground" style={{ fontSize: '0.85em' }}>
                          {file.mimeType ?? '—'}
                        </span>
                      </td>
                      <td className="whitespace-nowrap">
                        {file.fileSize != null ? formatBytes(file.fileSize) : '—'}
                      </td>
                      <td>
                        {file.sha256 ? (
                          <CopyHash hash={file.sha256} />
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </td>
                      <td>
                        {file.conversationId ? (
                          <Button
                            variant="link"
                            size="sm"
                            className="p-0"
                            style={{ fontSize: '0.8em' }}
                            onClick={() =>
                              navigate(
                                `/analysis/${fileId}/conversations?highlight=${file.conversationId}`
                              )
                            }
                          >
                            View conversation
                          </Button>
                        ) : (
                          <span
                            className="text-muted-foreground"
                            style={{ fontSize: '0.8em' }}
                            title="tshark --export-objects does not expose which TCP stream each HTTP object came from"
                          >
                            —
                          </span>
                        )}
                      </td>
                      <td>{methodBadge(file.extractionMethod)}</td>
                      <td>
                        {isSkipped ? (
                          <Badge
                            variant="warning"
                            title={
                              warnings?.maxFileSizeMb != null
                                ? `File exceeds the ${warnings.maxFileSizeMb} MB size limit and was not stored`
                                : 'File exceeds the configured size limit and was not stored'
                            }
                          >
                            <BanIcon className="mr-1" aria-hidden="true" />
                            Too large
                          </Badge>
                        ) : (
                          <div className="flex gap-1">
                            {nativePreviewMode(file.mimeType) && (
                              <Button
                                variant="outline"
                                size="sm"
                                className="whitespace-nowrap"
                                onClick={() => setPreviewFile(file)}
                                title="Preview in browser"
                              >
                                <CirclePlayIcon className="mr-1" aria-hidden="true" />
                                Preview
                              </Button>
                            )}
                            {renderableKind(file) && (
                              <>
                                <Button
                                  variant="outline"
                                  size="sm"
                                  className="whitespace-nowrap"
                                  onClick={() => setRenderedFile(file)}
                                  disabled={!viewRendered.allowed}
                                  aria-label={`Show ${renderableKind(file) === 'email' ? 'the email' : 'the page'} as it was shown`}
                                >
                                  <AppWindowIcon aria-hidden="true" className="mr-1" />
                                  As shown
                                </Button>
                                <PermissionLock
                                  action="VIEW_RENDERED_SESSIONS"
                                  className="self-center"
                                />
                              </>
                            )}
                            <Button
                              variant="outline"
                              size="sm"
                              className="whitespace-nowrap"
                              onClick={() => handleDownloadRequest(file)}
                              disabled={!exportPackets.allowed}
                            >
                              <DownloadIcon className="mr-1" aria-hidden="true" />
                              Download
                            </Button>
                            <PermissionLock action="EXPORT_PACKETS" className="self-center" />
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </ScrollableTable>
        )}
        {showPagination && (
          <div className="artifacts-foot">
            <Pagination
              currentPage={currentPage}
              totalPages={totalPages}
              totalItems={sorted.length}
              pageSize={pageSize}
              onPageChange={setPage}
              onPageSizeChange={ps => {
                setPageSize(ps);
                setPage(1);
              }}
            />
          </div>
        )}
      </ArtifactPane>

      {/* Inline media preview modal */}
      <SideDrawer
        show={filterOpen}
        onHide={() => setFilterOpen(false)}
        title="Filters"
        titleId="files-filter-drawer-title"
        badge={activeFilterCount}
        className="filter-drawer"
        footer={
          <FilterDrawerFooter
            onClearAll={clearFilters}
            canClear={activeFilterCount > 0}
            onDone={() => setFilterOpen(false)}
            doneLabel={`Show ${sorted.length.toLocaleString()} file${sorted.length === 1 ? '' : 's'}`}
          />
        }
      >
        <div className="mb-6">
          <PillSectionHeader
            label="MIME type"
            onSelectAll={() => setMimeTypeFilter(allMimeTypes)}
            onDeselectAll={() => setMimeTypeFilter([])}
          />
          <div className="flex flex-wrap gap-1">
            {allMimeTypes.map(mt => (
              <button
                key={mt}
                type="button"
                className={cn(
                  badgeVariants({ variant: 'secondary' }),
                  `rounded-full border-0 filter-pill ${mimeTypeFilter.includes(mt) ? 'active' : ''}`
                )}
                aria-pressed={mimeTypeFilter.includes(mt)}
                onClick={() => setMimeTypeFilter(prev => toggleIn(prev, mt))}
              >
                <Icon name={mimeIcon(mt)} aria-hidden="true" className="mr-1" />
                {mt}
                <FilterPillCount n={mimeCounts.get(mt) ?? 0} />
              </button>
            ))}
          </div>
        </div>
        {allMethods.length > 1 && (
          <div className="mb-6">
            <PillSectionHeader
              label="Extracted from"
              onSelectAll={() => setMethodFilter(allMethods)}
              onDeselectAll={() => setMethodFilter([])}
            />
            <div className="flex flex-wrap gap-1">
              {allMethods.map(m => (
                <button
                  key={m}
                  type="button"
                  className={cn(
                    badgeVariants({ variant: 'secondary' }),
                    `rounded-full border-0 filter-pill ${methodFilter.includes(m) ? 'active' : ''}`
                  )}
                  aria-pressed={methodFilter.includes(m)}
                  onClick={() => setMethodFilter(prev => toggleIn(prev, m))}
                >
                  {METHOD_LABEL[m] ?? m}
                  <FilterPillCount n={methodCounts.get(m) ?? 0} />
                </button>
              ))}
            </div>
          </div>
        )}
        {(storedCounts.get('skipped') ?? 0) + (storedFilter.includes('skipped') ? 1 : 0) > 0 && (
          <div className="mb-2">
            <PillSectionHeader
              label="Stored"
              onSelectAll={() => setStoredFilter(['stored', 'skipped'])}
              onDeselectAll={() => setStoredFilter([])}
            />
            <div className="flex flex-wrap gap-1">
              {(['stored', 'skipped'] as StoredKey[]).map(k => (
                <button
                  key={k}
                  type="button"
                  className={cn(
                    badgeVariants({ variant: 'secondary' }),
                    `rounded-full border-0 filter-pill ${storedFilter.includes(k) ? 'active' : ''}`
                  )}
                  aria-pressed={storedFilter.includes(k)}
                  onClick={() => setStoredFilter(prev => toggleIn(prev, k))}
                >
                  {k === 'stored' ? 'Stored' : 'Too large, not stored'}
                  <FilterPillCount n={storedCounts.get(k) ?? 0} />
                </button>
              ))}
            </div>
          </div>
        )}
      </SideDrawer>

      <SideDrawer
        show={previewFile !== null}
        onHide={() => setPreviewFile(null)}
        title={
          <>
            <CirclePlayIcon className="mr-2" aria-hidden="true" />
            Preview — {previewFile?.filename ?? '(unnamed)'}
          </>
        }
        titleId="file-preview-title"
        wide
        footer={
          <>
            <Button variant="secondary" onClick={() => setPreviewFile(null)}>
              Close
            </Button>
            <Button
              variant="outline"
              onClick={() => {
                setPreviewFile(null);
                handleDownloadRequest(previewFile!);
              }}
              disabled={!exportPackets.allowed}
            >
              <DownloadIcon className="mr-1" aria-hidden="true" />
              Download
            </Button>
          </>
        }
      >
        <div className="text-center">
          {previewFile &&
            (() => {
              const mode = nativePreviewMode(previewFile.mimeType);
              const url = getPreviewUrl(fileId, previewFile.id);
              if (mode === 'audio') {
                return (
                  <audio controls src={url} style={{ width: '100%' }}>
                    Your browser does not support audio playback.
                  </audio>
                );
              }
              if (mode === 'video') {
                return (
                  <video controls src={url} style={{ maxWidth: '100%', maxHeight: '60vh' }}>
                    Your browser does not support video playback.
                  </video>
                );
              }
              if (mode === 'image') {
                return (
                  <img
                    src={url}
                    alt={previewFile.filename ?? 'preview'}
                    style={{ maxWidth: '100%', maxHeight: '60vh', objectFit: 'contain' }}
                  />
                );
              }
              return null;
            })()}
          <Alert variant="warning" className="mt-4 mb-0 text-left" style={{ fontSize: '0.8rem' }}>
            <TriangleAlertIcon className="mr-1" aria-hidden="true" />
            Content rendered from a packet capture. Do not interact with active content on a
            production system.
          </Alert>
        </div>
      </SideDrawer>

      {/* Safety disclaimer modal */}
      <Dialog
        open={pendingDownload !== null}
        onOpenChange={open => {
          if (!open) setPendingDownload(null);
        }}
      >
        <DialogContent aria-describedby={undefined}>
          <DialogHeader>
            <DialogTitle>
              <TriangleAlertIcon className="text-warning mr-2" aria-hidden="true" />
              Download Warning
            </DialogTitle>
          </DialogHeader>
          <div>
            <p>You are about to download a file that was extracted from a packet capture:</p>
            <Alert variant="secondary" className="font-mono" style={{ fontSize: '0.85em' }}>
              {pendingDownload?.filename ?? '(unnamed)'}{' '}
              {pendingDownload?.fileSize != null && (
                <span className="text-muted-foreground">
                  ({formatBytes(pendingDownload.fileSize)})
                </span>
              )}
            </Alert>
            <Alert variant="warning" className="mb-0">
              <strong>Safety disclaimer:</strong> This file was transferred over the network and may
              contain malware, scripts, or other active content. Do <strong>not</strong> open or
              execute it on a production system. Use an isolated, sandboxed environment for
              analysis.
            </Alert>
          </div>
          <DialogFooter>
            <Button variant="secondary" onClick={() => setPendingDownload(null)}>
              Cancel
            </Button>
            <Button onClick={confirmDownload}>
              <DownloadIcon className="mr-1" aria-hidden="true" />
              Download anyway
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
      {fileId && (
        <RenderedViewDrawer
          fileId={fileId}
          file={renderedFile}
          onHide={() => setRenderedFile(null)}
        />
      )}
    </div>
  );
};
