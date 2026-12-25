import { useEffect, useState } from 'react';
import { ChevronDownIcon } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { SideDrawer } from '@components/common/SideDrawer';
import { Spinner } from '@components/common/Spinner/Spinner';
import { Pagination } from '@components/common/Pagination/Pagination';
import { formatDateTime } from '@/utils/formatters';
import {
  indicatorsService,
  TYPE_LABEL,
  type Indicator,
  type IndicatorFormat,
} from './indicatorsService';

const PAGE_SIZE = 25;

interface Props {
  show: boolean;
  onHide: () => void;
  fileId: string;
  /** May download (DOWNLOAD_REPORT). */
  canDownload: boolean;
}

/**
 * A capture's indicators of compromise (#1489): what will be exported, and the downloads, a STIX
 * 2.1 bundle for MISP or OpenCTI, or CSV / JSON for a block list.
 */
export function IndicatorsDrawer({ show, onHide, fileId, canDownload }: Props) {
  const [items, setItems] = useState<Indicator[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [page, setPage] = useState(1);
  const [busy, setBusy] = useState<IndicatorFormat | null>(null);
  const [downloadError, setDownloadError] = useState<string | null>(null);

  useEffect(() => {
    if (!show) return;
    let live = true;
    // Never the last list while the new one loads: it may be another capture's, or out of date.
    setItems(null);
    setError(null);
    setDownloadError(null);
    indicatorsService
      .list(fileId)
      .then(r => {
        if (!live) return;
        setItems(r);
        setError(null);
        setPage(1);
      })
      .catch(() => live && setError("Couldn't read the capture's indicators."));
    return () => {
      live = false;
    };
  }, [show, fileId]);

  const download = async (format: IndicatorFormat) => {
    setBusy(format);
    setDownloadError(null);
    try {
      await indicatorsService.download(fileId, format);
    } catch {
      setDownloadError("Couldn't make that file.");
    } finally {
      setBusy(null);
    }
  };

  const empty = items !== null && items.length === 0;
  const footer = (
    <>
      {(['stix', 'csv', 'json'] as const).map(f => (
        <Button
          key={f}
          type="button"
          variant={f === 'stix' ? 'default' : 'outline'}
          disabled={!canDownload || empty || items === null || busy !== null}
          onClick={() => void download(f)}
        >
          {f === 'stix' ? 'STIX 2.1 bundle' : f.toUpperCase()}
        </Button>
      ))}
      {/* #1698: the malicious ones only (confidence 50 or more), for sensors and filters. */}
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            type="button"
            variant="outline"
            disabled={!canDownload || empty || items === null || busy !== null}
          >
            For sensors
            <ChevronDownIcon aria-hidden="true" className="ml-1" />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <DropdownMenuItem onSelect={() => void download('zeek-intel')}>
            Zeek Intel file
          </DropdownMenuItem>
          <DropdownMenuItem onSelect={() => void download('blocklist-addresses')}>
            Block list: addresses (firewall)
          </DropdownMenuItem>
          <DropdownMenuItem onSelect={() => void download('blocklist-domains')}>
            Block list: domains (DNS filter)
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
    </>
  );

  const shown = items ? items.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE) : [];
  return (
    <SideDrawer
      show={show}
      onHide={onHide}
      title="Export indicators"
      titleId="indicators-title"
      wide
      footer={footer}
    >
      <p className="text-sm text-muted-foreground">
        The capture&apos;s indicators of compromise, from what the investigation concluded: C2
        servers and the URLs, server names and TLS / SSH fingerprints of the traffic with them,
        remote-access servers, and downloaded files. Never every address in the capture. Download
        them as a STIX 2.1 bundle for MISP or OpenCTI, or as CSV or JSON.{' '}
        <strong>For sensors</strong> gives a Zeek Intel file and plain block lists of addresses or
        domains, holding only the malicious ones (confidence 50 or more): server names and TLS
        fingerprints seen with a C2 are context, not something to block.
      </p>
      {!canDownload && (
        <p className="text-sm text-muted-foreground">
          You don&apos;t have permission to download reports.
        </p>
      )}
      {downloadError && <p className="text-sm text-destructive">{downloadError}</p>}
      {error && <p className="text-sm text-destructive">{error}</p>}
      {!items && !error && (
        <div className="text-muted-foreground text-sm py-4">
          <Spinner animation="border" size="sm" className="mr-2" />
          Reading the indicators…
        </div>
      )}
      {empty && (
        <p className="text-sm mb-0" data-testid="indicators-empty">
          No indicators: the investigation found no C2, remote-access server or downloaded file in
          this capture.
        </p>
      )}
      {items && items.length > 0 && (
        <>
          <table
            className="data-table data-table-sm text-sm align-middle"
            data-testid="indicators-table"
          >
            <thead>
              <tr>
                <th scope="col">Type</th>
                <th scope="col">Value</th>
                <th scope="col" className="text-right">
                  Confidence
                </th>
                <th scope="col">Seen</th>
                <th scope="col">Why</th>
              </tr>
            </thead>
            <tbody>
              {shown.map(i => (
                <tr key={`${i.type}|${i.value}`}>
                  <td className="whitespace-nowrap">{TYPE_LABEL[i.type]}</td>
                  <td className="break-words">
                    <code>{i.value}</code>
                    {i.malware.length > 0 && (
                      <div className="text-muted-foreground">{i.malware.join(', ')}</div>
                    )}
                  </td>
                  <td className="text-right">{i.confidence}</td>
                  <td className="whitespace-nowrap">
                    {i.firstSeen ? formatDateTime(i.firstSeen) : '—'}
                  </td>
                  <td>
                    {i.sources.join('; ')}
                    {i.techniques.length > 0 && (
                      <div className="text-muted-foreground">{i.techniques.join(', ')}</div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {items.length > PAGE_SIZE && (
            <Pagination
              currentPage={page}
              totalPages={Math.ceil(items.length / PAGE_SIZE)}
              totalItems={items.length}
              pageSize={PAGE_SIZE}
              onPageChange={setPage}
              showPageSizeSelector={false}
              compact
            />
          )}
        </>
      )}
    </SideDrawer>
  );
}
