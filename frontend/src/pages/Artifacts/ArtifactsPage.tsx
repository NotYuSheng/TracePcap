import { useEffect, useState, type ReactNode } from 'react';
import { Link, Navigate, useNavigate, useOutletContext, useParams } from 'react-router-dom';
import { Badge } from '@govtechsg/sgds-react';
import type { AnalysisOutletContext } from '@/pages/Analysis/AnalysisPage';
import { ExtractedFilesPage } from '@/pages/ExtractedFiles';
import { ArtifactSection, type ArtifactColumn } from '@/features/artifacts/ArtifactSection';
import { ArtifactPane } from '@/features/artifacts/ArtifactPane';
import { SecretCell } from '@/features/artifacts/SecretCell';
import {
  artifactsService,
  type ArtifactRow,
  type ArtifactSectionKey,
  type ArtifactSummary,
} from '@/features/artifacts/artifactsService';
import {
  formatBytes,
  formatClock,
  formatDate,
  formatDateTime,
  formatIpPort,
  formatNumber,
  toMs,
} from '@/utils/formatters';
import './ArtifactsPage.css';

type SectionKey = 'files' | ArtifactSectionKey;

interface SectionMeta {
  key: SectionKey;
  label: string;
  icon: string;
  /** What this section lists, under its heading. */
  blurb: string;
  /** Where its rows come from, on the "from …" tag. */
  source: string;
  /** How its rows are worked out, in the tag's "How it's measured" popover (Files writes its own). */
  measured?: ReactNode;
  measuredTitle: string;
  count: (s: ArtifactSummary) => number | undefined;
}

const SECTIONS: SectionMeta[] = [
  {
    key: 'files',
    label: 'Files',
    icon: 'bi-file-earmark-arrow-down',
    blurb: 'Files carried over HTTP, SMB, email and TFTP, and files carved from the raw traffic.',
    source: 'tshark and Tika',
    measuredTitle: 'How files are found',
    count: s => s.files,
  },
  {
    key: 'credentials',
    label: 'Credentials',
    icon: 'bi-key',
    blurb: 'Logins the capture carried: cleartext passwords (with whether the server accepted them) and NTLM password hashes (with how to crack them). Secrets stay hidden until someone allowed to see them reveals one; each reveal is audited.',
    source: 'tshark',
    measured: (
      <>
        <p className="mb-2">
          <strong>Cleartext:</strong> each TCP stream is followed through its login — HTTP Basic, FTP and POP3{' '}
          <code>USER</code> / <code>PASS</code>, IMAP <code>LOGIN</code>, and SMTP <code>AUTH LOGIN</code> /{' '}
          <code>PLAIN</code> (decoded from base64). The server&apos;s next answer says whether it worked:{' '}
          <em>No answer</em> when the capture ends first.
        </p>
        <p className="mb-2">
          <strong>Hashes:</strong> NTLM authentication (SMB, HTTP, LDAP, RPC, mail) pairs the server&apos;s challenge
          with the client&apos;s response into a <em>NetNTLMv1 / v2</em> hash, shown as the hashcat line to crack it
          with. These are salted by the challenge, so only a wordlist recovers them, not a lookup table.
        </p>
        <p className="mb-2">
          Logins over TLS (HTTPS, FTPS, IMAPS, SMTPS) are encrypted and don&apos;t appear. Kerberos hashes, and NTLM
          in protocols tshark doesn&apos;t dissect, come next.
        </p>
        <p className="mb-0">
          <em>Reveal</em> needs the Reveal captured passwords permission, and writes who revealed which login to the
          audit log (never the password).
        </p>
      </>
    ),
    measuredTitle: 'How the credentials and hashes are found',
    count: s => s.credentials,
  },
  {
    key: 'websites',
    label: 'Websites',
    icon: 'bi-globe2',
    blurb: 'Every server name the capture’s clients reached (from TLS SNI, the HTTP Host, or a DNS answer), most-visited first.',
    source: 'tshark and nDPI',
    measured: (
      <>
        <p className="mb-2">
          A conversation&apos;s server name comes from its TLS handshake (SNI), its HTTP <code>Host</code>{' '}
          header, or a DNS answer for the server&apos;s address. Names are grouped regardless of case.
        </p>
        <p className="mb-0">
          The server is the side that didn&apos;t open the conversation. A lock means at least one of its
          conversations used TLS. Up to five clients and servers are listed; <em>+N</em> says how many more.
        </p>
      </>
    ),
    measuredTitle: 'How the websites are found',
    count: s => s.websites,
  },
  {
    key: 'dns-names',
    label: 'DNS lookups',
    icon: 'bi-signpost-split',
    blurb: 'Every name looked up, across every DNS server, with what it resolved to. Unanswered names are often typos, blocked sites or malware trying generated domains.',
    source: 'tshark',
    measured: (
      <>
        <p className="mb-2">
          Every DNS query and its response, kept per DNS server, merged here by name regardless of case.
          <em> Lookups</em> counts the queries; the answer is up to ten addresses it resolved to, or the
          response code when it never resolved (NXDOMAIN, SERVFAIL…).
        </p>
        <p className="mb-0">DNS over HTTPS or TLS is encrypted, so those lookups don&apos;t appear.</p>
      </>
    ),
    measuredTitle: 'How the DNS lookups are counted',
    count: s => s.dnsNames,
  },
  {
    key: 'web-requests',
    label: 'Web requests',
    icon: 'bi-link-45deg',
    blurb: 'Every path a web server in the capture served, and how its requests fared. Encrypted (HTTPS) requests can’t be read, so only plain HTTP appears.',
    source: 'tshark',
    measured: (
      <>
        <p className="mb-2">
          Every plain-HTTP request, grouped by server, method and path. <em>Status</em> is the most common
          response; <em>Errors</em> counts 4xx and 5xx responses.
        </p>
        <p className="mb-0">HTTPS is encrypted, so its requests don&apos;t appear; their server names are under Websites.</p>
      </>
    ),
    measuredTitle: 'How the web requests are grouped',
    count: s => s.webRequests,
  },
  {
    key: 'certificates',
    label: 'Certificates',
    icon: 'bi-patch-check',
    blurb: 'Every server certificate seen in a TLS handshake, and the servers that sent it.',
    source: 'tshark',
    measured: (
      <>
        <p className="mb-2">
          The certificate each server sent in its TLS handshake, grouped by subject, issuer and validity.
          <em> Self-signed</em> means it names itself as its issuer; <em>Expired</em> means it had expired by the
          end of this capture.
        </p>
        <p className="mb-0">TLS 1.3 encrypts the certificate, so only TLS 1.2 and older handshakes show one.</p>
      </>
    ),
    measuredTitle: 'How the certificates are read',
    count: s => s.certificates,
  },
  {
    key: 'user-agents',
    label: 'User agents',
    icon: 'bi-window',
    blurb: 'Every HTTP user agent, the software a client says it is, and the clients that sent it. A script or an unusual tool stands out here.',
    source: 'tshark',
    measured: (
      <>
        <p className="mb-2">
          The <code>User-Agent</code> header of every plain-HTTP request, with the clients that sent it.
          Counts are conversations, not requests.
        </p>
        <p className="mb-0">
          Browsers, update services, scripts (<code>curl</code>, <code>python-requests</code>) and malware all
          announce themselves here, but the header is easy to fake: treat it as a claim.
        </p>
      </>
    ),
    measuredTitle: 'How the user agents are counted',
    count: s => s.userAgents,
  },
];

const FILES = SECTIONS.find(s => s.key === 'files')!;
/** The Files section's heading, from its entry above: Files frames itself, with its own filters. */
const FILES_PANE = {
  icon: FILES.icon,
  title: FILES.label,
  blurb: FILES.blurb,
  source: FILES.source,
  measuredTitle: FILES.measuredTitle,
};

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

/** For a hash: how to crack it (its hashcat mode) and that it's salted. */
function HashBadges({ row }: { row: ArtifactRow<'credentials'> }) {
  return (
    <span className="d-inline-flex flex-wrap gap-1">
      {row.hashcatMode != null && (
        <Badge bg="info" text="dark" title="Crack it offline with this hashcat mode">
          hashcat {row.hashcatMode}
        </Badge>
      )}
      {row.salted && (
        <Badge bg="light" text="dark" title="Salted by the server's challenge: a lookup table can't reverse it; a wordlist can">
          Salted
        </Badge>
      )}
    </span>
  );
}

/** Whether the server took the login: a working password in the clear is the finding. */
function OutcomeBadge({ outcome }: { outcome?: string }) {
  if (outcome === 'ACCEPTED')
    return (
      <Badge bg="danger" title="The server accepted it: a working password, sent in the clear">
        Accepted
      </Badge>
    );
  if (outcome === 'REFUSED') return <Badge bg="secondary">Refused</Badge>;
  return (
    <Badge bg="light" text="dark" title="The capture has no answer from the server">
      No answer
    </Badge>
  );
}

/** A time as its date over its clock, each on one line, so the column stays narrow. */
function When({ at }: { at?: string }) {
  if (!at) return <span className="text-muted">—</span>;
  return (
    <span className="text-nowrap" title={formatDateTime(at)}>
      {formatDate(at)}
      <span className="d-block small text-muted">{formatClock(at, { zone: true })}</span>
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
    { header: 'First seen', cell: r => <When at={r.firstSeen} /> },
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
  const creds: ArtifactColumn<'credentials'>[] = [
    {
      header: 'Protocol',
      cell: r => (
        <span className="text-nowrap">
          <Badge bg={r.secretKind === 'hash' ? 'dark' : 'secondary'}>{r.protocol}</Badge>{' '}
          <span className="small text-muted">{r.mechanism}</span>
        </span>
      ),
    },
    {
      header: 'User',
      cell: r => (
        <span className="text-break">
          <span className="font-monospace">{r.username || <em className="text-muted">(none)</em>}</span>
          {r.anonymous && (
            <Badge bg="light" text="dark" className="ms-1" title="An anonymous login: its password is usually an email address">
              Anonymous
            </Badge>
          )}
        </span>
      ),
    },
    {
      header: 'Secret',
      cell: r => (
        <SecretCell
          key={r.id}
          fileId={fileId}
          credentialId={r.id ?? 0}
          masked={r.maskedSecret ?? ''}
          username={r.username ?? ''}
          kind={r.secretKind}
        />
      ),
    },
    { header: 'Worked / crack', cell: r => (r.secretKind === 'hash' ? <HashBadges row={r} /> : <OutcomeBadge outcome={r.outcome} />) },
    { header: 'Client', cell: r => <Addresses ips={r.clientIp ? [r.clientIp] : []} fileId={fileId} /> },
    {
      header: 'Server',
      cell: r => (
        <span>
          {r.serverIp && (
            <Link
              to={`/analysis/${fileId}/conversations?ip=${encodeURIComponent(r.serverIp)}`}
              className="font-monospace artifact-ip text-nowrap"
              title={`Conversations of ${r.serverIp}`}
            >
              {formatIpPort(r.serverIp, r.serverPort)}
            </Link>
          )}
          {r.target && <div className="small text-muted text-break">{r.target}</div>}
        </span>
      ),
    },
    { header: 'Sent', numeric: true, cell: r => formatNumber(r.count ?? 0) },
    { header: 'First seen', cell: r => <When at={r.firstSeen} /> },
  ];
  return { websites, dns, web, certs, agents, creds };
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
      return <ExtractedFilesPage pane={FILES_PANE} />;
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
    case 'credentials':
      return (
        <ArtifactSection fileId={fileId} section="credentials" columns={c.creds} rowKey={r => r.id ?? 0}
          searchLabel="Search users or addresses" noun={['credential', 'credentials']}
          emptyText="No cleartext logins or password hashes were found in this capture." />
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
        <div className="artifacts-body">
          {meta.key === 'files' ? (
            // Files frames itself in the same pane, with its filters and its notes.
            <SectionBody key="files" section="files" fileId={fileId} captureEnd={captureEnd} />
          ) : (
            <ArtifactPane
              id={`artifact-${meta.key}`}
              icon={meta.icon}
              title={meta.label}
              count={summary ? meta.count(summary) : null}
              blurb={meta.blurb}
              source={meta.source}
              measured={meta.measured}
              measuredTitle={meta.measuredTitle}
            >
              {/* Keyed so a new section starts fresh: no carried-over search, page or rows. */}
              <SectionBody key={meta.key} section={meta.key} fileId={fileId} captureEnd={captureEnd} />
            </ArtifactPane>
          )}
        </div>
      </div>
    </div>
  );
};
