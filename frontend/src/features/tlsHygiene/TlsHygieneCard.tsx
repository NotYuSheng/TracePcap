import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';
import { formatIpPort, formatNumber } from '@/utils/formatters';
import { Pagination } from '@components/common/Pagination/Pagination';
import { Badge } from '@govtechsg/sgds-react';
import { findingBadgeBg, findingBadgeText } from '@/utils/severityColors';

/** Mirrors TlsHygieneService.Result (#1486). */
export interface TlsFindings {
  tlsConversations: number;
  servers: {
    server: string;
    port: number | null;
    serverName: string | null;
    problems: { kind: string; detail: string }[];
    labels: string[];
    conversations: number;
  }[];
}

const PAGE_SIZE = 8;
/** The kinds that matter most are critical; the rest are hygiene, high. Colours from the shared owner. */
const SERIOUS = new Set(['EXPIRED', 'NOT_YET_VALID', 'NAME_MISMATCH', 'SELF_SIGNED']);
const severityOf = (kind: string) => (SERIOUS.has(kind) ? 'CRITICAL' : 'HIGH');

/**
 * The Overview's TLS card (#1486): servers whose certificates or handshakes have problems, judged
 * at the capture's own time. Hidden when the capture has no TLS.
 */
export function TlsHygieneCard({ fileId }: { fileId: string }) {
  const [data, setData] = useState<TlsFindings | null>(null);
  const [page, setPage] = useState(1);
  // Another capture: never its list, or a page past the new one's end.
  const [shownFor, setShownFor] = useState(fileId);
  if (shownFor !== fileId) {
    setShownFor(fileId);
    setData(null);
    setPage(1);
  }

  useEffect(() => {
    let live = true;
    apiClient
      .get<TlsFindings>(API_ENDPOINTS.TLS_FINDINGS(fileId))
      .then(r => live && setData(r.data))
      .catch(() => live && setData(null));
    return () => {
      live = false;
    };
  }, [fileId]);

  if (!data || data.tlsConversations === 0) return null;
  const servers = data.servers;
  const shown = servers.slice((page - 1) * PAGE_SIZE, page * PAGE_SIZE);
  return (
    <section className="ov-card" aria-labelledby="ov-tls" data-testid="tls-hygiene-card">
      <div className="ov-head">
        <h2 id="ov-tls">TLS hygiene</h2>
      </div>
      <p className="small text-muted mb-2">
        {servers.length === 0
          ? `No certificate or protocol problems in ${formatNumber(data.tlsConversations)} TLS conversations.`
          : `${servers.length} server${servers.length === 1 ? '' : 's'} with problems, in ${formatNumber(data.tlsConversations)} TLS conversations. Judged at the capture's time; no chain is checked against a root store.`}
      </p>
      {servers.length > 0 && (
        <ul className="list-unstyled small mb-0 d-flex flex-column gap-2">
          {shown.map(s => (
            <li key={`${s.server}|${s.port}|${s.serverName}`} className="border rounded p-2">
              <div className="d-flex flex-wrap align-items-baseline gap-2">
                <code>{s.port != null ? formatIpPort(s.server, s.port) : s.server}</code>
                {s.serverName && <span className="text-muted">{s.serverName}</span>}
                <Link
                  className="ms-auto"
                  to={`/analysis/${fileId}/conversations?ip=${encodeURIComponent(s.server)}${s.port != null ? `&port=${s.port}` : ''}`}
                >
                  {formatNumber(s.conversations)} conversation{s.conversations === 1 ? '' : 's'}
                </Link>
              </div>
              <div className="d-flex flex-wrap gap-1 mt-1">
                {s.problems.map((p, i) => (
                  <Badge key={p.kind} bg={findingBadgeBg(severityOf(p.kind))} text={findingBadgeText(severityOf(p.kind))}>
                    {s.labels[i]}: {p.detail}
                  </Badge>
                ))}
              </div>
            </li>
          ))}
        </ul>
      )}
      {servers.length > PAGE_SIZE && (
        <Pagination
          currentPage={page}
          totalPages={Math.ceil(servers.length / PAGE_SIZE)}
          totalItems={servers.length}
          pageSize={PAGE_SIZE}
          onPageChange={setPage}
          showPageSizeSelector={false}
          compact
        />
      )}
    </section>
  );
}
