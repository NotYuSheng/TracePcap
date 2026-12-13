import { useEffect, useState, type ReactNode } from 'react';
import { Link, Navigate, useNavigate, useOutletContext, useParams } from 'react-router-dom';
import { Badge } from '@govtechsg/sgds-react';
import type { AnalysisOutletContext } from '@/pages/Analysis/AnalysisPage';
import { ExtractedFilesPage } from '@/pages/ExtractedFiles';
import { ArtifactSection, type ArtifactColumn } from '@/features/artifacts/ArtifactSection';
import {
  artifactsService,
  type ArtifactSectionKey,
  type ArtifactSummary,
} from '@/features/artifacts/artifactsService';
import { formatBytes, formatDate, formatDateTime, formatNumber, toMs } from '@/utils/formatters';
import './ArtifactsPage.css';

type SectionKey = 'files' | ArtifactSectionKey;

interface SectionMeta {
  key: SectionKey;
  label: string;
  icon: string;
  /** What this section lists, under its heading. */
  blurb: string;
  count: (s: ArtifactSummary) => number | undefined;
}

const SECTIONS: SectionMeta[] = [
  {
    key: 'files',
    label: 'Files',
    icon: 'bi-file-earmark-arrow-down',
    blurb: 'Files carried over HTTP, SMB, email and TFTP, and files carved from the raw traffic.',
    count: s => s.files,
  },
  {
    key: 'websites',
    label: 'Websites',
    icon: 'bi-globe2',
    blurb: 'Every server name the capture’s clients reached (from TLS SNI, the HTTP Host, or a DNS answer), most-visited first.',
    count: s => s.websites,
  },
  {
    key: 'dns-names',
    label: 'DNS lookups',
    icon: 'bi-signpost-split',
    blurb: 'Every name looked up, across every DNS server, with what it resolved to. Unanswered names are often typos, blocked sites or malware trying generated domains.',
    count: s => s.dnsNames,
  },
  {
    key: 'web-requests',
    label: 'Web requests',
    icon: 'bi-link-45deg',
    blurb: 'Every path a web server in the capture served, and how its requests fared. Encrypted (HTTPS) requests can’t be read, so only plain HTTP appears.',
    count: s => s.webRequests,
  },
  {
    key: 'certificates',
    label: 'Certificates',
    icon: 'bi-patch-check',
    blurb: 'Every server certificate seen in a TLS handshake, and the servers that sent it.',
    count: s => s.certificates,
  },
  {
    key: 'user-agents',
    label: 'User agents',
    icon: 'bi-window',
    blurb: 'Every HTTP user agent, the software a client says it is, and the clients that sent it. A script or an unusual tool stands out here.',
    count: s => s.userAgents,
  },
];

/** A handful of addresses, each opening its conversations; "+N" when there are more. */
function Addresses({ ips, total, fileId }: { ips: string[]; total?: number; fileId: string }) {
  if (ips.length === 0) return <span className="text-muted">—</span>;
  const more = (total ?? ips.length) - ips.length;
  return (
    <span className="d-inline-flex flex-wrap gap-1">
      {ips.map(ip => (
        <Link
          key={ip}
          to={`/analysis/${fileId}/conversations?ip=${encodeURIComponent(ip)}`}
          className="font-monospace artifact-ip"
          title={`Conversations of ${ip}`}
        >
          {ip}
        </Link>
      ))}
      {more > 0 && <span className="text-muted">+{formatNumber(more)}</span>}
    </span>
  );
}

const list = (xs?: string[]) => (xs && xs.length > 0 ? xs.join(', ') : '—');

/**
 * @param captureEnd when the capture ends (ms): a certificate is "Expired" if it had expired by
 *   then, not merely by today, so an old capture doesn't flag certificates valid at the time.
 */
function columns(fileId: string, captureEnd: number | null) {
  const websites: ArtifactColumn<'websites'>[] = [
    {
      header: 'Name',
      cell: r => (
        <span className="artifact-name">
          {r.encrypted && <i className="bi bi-lock-fill text-muted me-1" aria-label="Encrypted (TLS)" />}
          {r.name}
        </span>
      ),
    },
    { header: 'Conversations', numeric: true, cell: r => formatNumber(r.conversations ?? 0) },
    { header: 'Clients', cell: r => <Addresses ips={r.clients ?? []} total={r.clientCount} fileId={fileId} /> },
    { header: 'Servers', cell: r => <Addresses ips={r.servers ?? []} total={r.serverCount} fileId={fileId} /> },
    { header: 'Bytes', numeric: true, cell: r => formatBytes(r.bytes ?? 0) },
    { header: 'App', cell: r => list(r.apps) },
    { header: 'First seen', cell: r => (r.firstSeen ? formatDateTime(r.firstSeen) : '—') },
  ];
  const dns: ArtifactColumn<'dns-names'>[] = [
    { header: 'Name', cell: r => <span className="artifact-name">{r.name}</span> },
    { header: 'Types', cell: r => list(r.types) },
    { header: 'Lookups', numeric: true, cell: r => formatNumber(r.lookups ?? 0) },
    {
      header: 'Answer',
      cell: r =>
        r.answered ? (
          <span className="font-monospace text-break">{list(r.resolvedTo)}</span>
        ) : (
          <Badge bg="warning" text="dark">{list(r.responseCodes) === '—' ? 'No answer' : list(r.responseCodes)}</Badge>
        ),
    },
    { header: 'DNS servers', cell: r => <Addresses ips={r.servers ?? []} total={r.serverCount} fileId={fileId} /> },
  ];
  const web: ArtifactColumn<'web-requests'>[] = [
    { header: 'Server', cell: r => <Addresses ips={r.server ? [r.server] : []} fileId={fileId} /> },
    { header: 'Method', cell: r => r.method ?? '—' },
    { header: 'Path', cell: r => <span className="font-monospace text-break">{r.path}</span> },
    { header: 'Requests', numeric: true, cell: r => formatNumber(r.requests ?? 0) },
    { header: 'Status', numeric: true, cell: r => r.topStatus ?? '—' },
    {
      header: 'Errors',
      numeric: true,
      cell: r => {
        const errors = (r.clientErrors ?? 0) + (r.serverErrors ?? 0);
        return errors > 0 ? <span className="text-danger">{formatNumber(errors)}</span> : '0';
      },
    },
    { header: 'Content type', cell: r => r.contentType ?? '—' },
    { header: 'Server software', cell: r => r.serverSoftware ?? '—' },
  ];
  const certs: ArtifactColumn<'certificates'>[] = [
    {
      header: 'Subject',
      cell: r => (
        <span className="text-break">
          {r.subject ?? '—'}
          {r.selfSigned && (
            <Badge bg="warning" text="dark" className="ms-1">
              Self-signed
            </Badge>
          )}
        </span>
      ),
    },
    { header: 'Issuer', cell: r => <span className="text-break">{r.issuer ?? '—'}</span> },
    {
      header: 'Valid',
      cell: r => {
        const end = toMs(r.notAfter);
        const expired = end != null && end < (captureEnd ?? Date.now());
        return (
          <span>
            {r.notBefore ? formatDate(r.notBefore) : '?'} – {r.notAfter ? formatDate(r.notAfter) : '?'}
            {expired && (
              <Badge bg="danger" className="ms-1" title="Already expired when this traffic was captured">
                Expired
              </Badge>
            )}
          </span>
        );
      },
    },
    { header: 'Names', cell: r => <span className="text-break">{list(r.sans)}</span> },
    {
      header: 'Key',
      cell: r => [r.keyType, r.keyBits ? `${r.keyBits}-bit` : null].filter(Boolean).join(' ') || '—',
    },
    { header: 'Servers', cell: r => <Addresses ips={r.servers ?? []} total={r.serverCount} fileId={fileId} /> },
    { header: 'Conversations', numeric: true, cell: r => formatNumber(r.conversations ?? 0) },
  ];
  const agents: ArtifactColumn<'user-agents'>[] = [
    { header: 'User agent', cell: r => <span className="font-monospace text-break">{r.userAgent}</span> },
    { header: 'Conversations', numeric: true, cell: r => formatNumber(r.conversations ?? 0) },
    { header: 'Clients', cell: r => <Addresses ips={r.clients ?? []} total={r.clientCount} fileId={fileId} /> },
  ];
  return { websites, dns, web, certs, agents };
}

function SectionBody({
  section,
  fileId,
  captureEnd,
}: {
  section: SectionKey;
  fileId: string;
  captureEnd: number | null;
}): ReactNode {
  const c = columns(fileId, captureEnd);
  switch (section) {
    case 'files':
      return <ExtractedFilesPage />;
    case 'websites':
      return (
        <ArtifactSection fileId={fileId} section="websites" columns={c.websites} searchLabel="Search names"
          noun={['website', 'websites']} emptyText="No server names were seen in this capture." />
      );
    case 'dns-names':
      return (
        <ArtifactSection fileId={fileId} section="dns-names" columns={c.dns} searchLabel="Search names"
          noun={['name', 'names']} emptyText="No DNS lookups were seen in this capture." />
      );
    case 'web-requests':
      return (
        <ArtifactSection fileId={fileId} section="web-requests" columns={c.web} searchLabel="Search paths or servers"
          noun={['path', 'paths']} emptyText="No plain-HTTP requests were seen in this capture." />
      );
    case 'certificates':
      return (
        <ArtifactSection fileId={fileId} section="certificates" columns={c.certs}
          searchLabel="Search subject, issuer or names" noun={['certificate', 'certificates']}
          emptyText="No server certificates were seen. TLS 1.3 encrypts them, so only older handshakes show one." />
      );
    case 'user-agents':
      return (
        <ArtifactSection fileId={fileId} section="user-agents" columns={c.agents} searchLabel="Search user agents"
          noun={['user agent', 'user agents']} emptyText="No HTTP user agents were seen in this capture." />
      );
  }
}

/**
 * Everything the capture revealed, in one place (#1528): files, websites, DNS lookups, web
 * requests, certificates and user agents, one section at a time.
 */
export const ArtifactsPage = () => {
  const { fileId, data } = useOutletContext<AnalysisOutletContext>();
  const captureEnd = data?.timeRange?.[1] ?? null;
  const { section } = useParams<{ section?: string }>();
  const navigate = useNavigate();
  const [summary, setSummary] = useState<ArtifactSummary | null>(null);

  useEffect(() => {
    let cancelled = false;
    artifactsService
      .summary(fileId)
      .then(s => !cancelled && setSummary(s))
      .catch(() => !cancelled && setSummary(null));
    return () => {
      cancelled = true;
    };
  }, [fileId]);

  const meta = SECTIONS.find(s => s.key === section);
  if (!meta) return <Navigate to={`/analysis/${fileId}/artifacts/files`} replace />;

  const activeCount = summary ? meta.count(summary) : undefined;

  return (
    <div className="d-flex flex-column gap-3" data-testid="artifacts-page">
      <div>
        <h2 className="h4 mb-1">Artifacts</h2>
        <p className="text-muted small mb-0">
          Everything this capture revealed, in one place. Pick a section; every address opens its conversations.
        </p>
      </div>
      <div className="artifacts-layout">
        <nav className="artifacts-nav" aria-label="Artifact sections">
          {SECTIONS.map(s => {
            const n = summary ? s.count(summary) : undefined;
            const active = s.key === meta.key;
            return (
              <button
                key={s.key}
                type="button"
                aria-current={active ? 'page' : undefined}
                onClick={() => navigate(`/analysis/${fileId}/artifacts/${s.key}`)}
                className={`artifacts-nav-link${active ? ' active' : ''}`}
              >
                <i className={`bi ${s.icon} artifacts-nav-icon`} aria-hidden="true" />
                <span className="flex-grow-1 text-start">{s.label}</span>
                {n != null && <span className="artifacts-count">{formatNumber(n)}</span>}
              </button>
            );
          })}
        </nav>
        {meta.key === 'files' ? (
          <section className="artifacts-body" aria-label="Files">
            <SectionBody key="files" section="files" fileId={fileId} captureEnd={captureEnd} />
          </section>
        ) : (
          <section className="artifacts-pane" aria-labelledby="artifact-section-title">
            <header className="artifacts-pane-head">
              <h3 id="artifact-section-title" className="artifacts-pane-title">
                <i className={`bi ${meta.icon}`} aria-hidden="true" /> {meta.label}
                {activeCount != null && (
                  <span className="artifacts-pane-count">{formatNumber(activeCount)}</span>
                )}
              </h3>
              <p className="artifacts-pane-blurb">{meta.blurb}</p>
            </header>
            <div className="artifacts-pane-body">
              {/* Keyed so a new section starts fresh: no carried-over search, page or rows. */}
              <SectionBody key={meta.key} section={meta.key} fileId={fileId} captureEnd={captureEnd} />
            </div>
          </section>
        )}
      </div>
    </div>
  );
};
