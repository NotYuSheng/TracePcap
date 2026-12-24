import { useEffect, useState, type ReactNode } from 'react';
import { Navigate, useNavigate, useOutletContext, useParams } from 'react-router-dom';
import type { AnalysisOutletContext } from '@/pages/Analysis/AnalysisPage';
import { ExtractedFilesPage } from '@/pages/ExtractedFiles';
import { ArtifactSection } from '@/features/artifacts/ArtifactSection';
import { ArtifactPane } from '@/features/artifacts/ArtifactPane';
import { artifactColumns } from '@/features/artifacts/artifactColumns';
import {
  artifactsService,
  type ArtifactSectionKey,
  type ArtifactSummary,
} from '@/features/artifacts/artifactsService';
import { formatNumber } from '@/utils/formatters';
import './ArtifactsPage.css';
import { Icon } from '@components/common/Icon';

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
    blurb:
      'Logins the capture carried: cleartext passwords (with whether the server accepted them) and NTLM password hashes (with how to crack them). Secrets stay hidden until someone allowed to see them reveals one; each reveal is audited.',
    source: 'tshark',
    measured: (
      <>
        <p className="mb-2">
          <strong>Cleartext:</strong> each TCP stream is followed through its login — HTTP Basic,
          FTP and POP3 <code>USER</code> / <code>PASS</code>, IMAP <code>LOGIN</code>, and SMTP{' '}
          <code>AUTH LOGIN</code> / <code>PLAIN</code> (decoded from base64). The server&apos;s next
          answer says whether it worked: <em>No answer</em> when the capture ends first.
        </p>
        <p className="mb-2">
          <strong>Hashes:</strong> NTLM authentication (SMB, HTTP, LDAP, RPC, mail) pairs the
          server&apos;s challenge with the client&apos;s response into a <em>NetNTLMv1 / v2</em>{' '}
          hash, shown as the hashcat line to crack it with. These are salted by the challenge, so
          only a wordlist recovers them, not a lookup table.
        </p>
        <p className="mb-2">
          Logins over TLS (HTTPS, FTPS, IMAPS, SMTPS) are encrypted and don&apos;t appear. Kerberos
          hashes, and NTLM in protocols tshark doesn&apos;t dissect, come next.
        </p>
        <p className="mb-0">
          <em>Reveal</em> needs the Reveal captured passwords permission, and writes who revealed
          which login to the audit log (never the password).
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
    blurb:
      'Every server name the capture’s clients reached (from TLS SNI, the HTTP Host, or a DNS answer), most-visited first.',
    source: 'tshark and nDPI',
    measured: (
      <>
        <p className="mb-2">
          A conversation&apos;s server name comes from its TLS handshake (SNI), its HTTP{' '}
          <code>Host</code> header, or a DNS answer for the server&apos;s address. Names are grouped
          regardless of case.
        </p>
        <p className="mb-0">
          The server is the side that didn&apos;t open the conversation. A lock means at least one
          of its conversations used TLS. Up to five clients and servers are listed; <em>+N</em> says
          how many more.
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
    blurb:
      'Every name looked up, across every DNS server, with what it resolved to. Unanswered names are often typos, blocked sites or malware trying generated domains.',
    source: 'tshark',
    measured: (
      <>
        <p className="mb-2">
          Every DNS query and its response, kept per DNS server, merged here by name regardless of
          case.
          <em> Lookups</em> counts the queries; the answer is up to ten addresses it resolved to, or
          the response code when it never resolved (NXDOMAIN, SERVFAIL…).
        </p>
        <p className="mb-0">
          DNS over HTTPS or TLS is encrypted, so those lookups don&apos;t appear.
        </p>
      </>
    ),
    measuredTitle: 'How the DNS lookups are counted',
    count: s => s.dnsNames,
  },
  {
    key: 'web-requests',
    label: 'Web requests',
    icon: 'bi-link-45deg',
    blurb:
      'Every path a web server in the capture served, and how its requests fared. Encrypted (HTTPS) requests can’t be read, so only plain HTTP appears.',
    source: 'tshark',
    measured: (
      <>
        <p className="mb-2">
          Every plain-HTTP request, grouped by server, method and path. <em>Status</em> is the most
          common response; <em>Errors</em> counts 4xx and 5xx responses.
        </p>
        <p className="mb-0">
          HTTPS is encrypted, so its requests don&apos;t appear; their server names are under
          Websites.
        </p>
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
          The certificate each server sent in its TLS handshake, grouped by subject, issuer and
          validity.
          <em> Self-signed</em> means it names itself as its issuer; <em>Expired</em> means it had
          expired by the end of this capture.
        </p>
        <p className="mb-0">
          TLS 1.3 encrypts the certificate, so only TLS 1.2 and older handshakes show one.
        </p>
      </>
    ),
    measuredTitle: 'How the certificates are read',
    count: s => s.certificates,
  },
  {
    key: 'user-agents',
    label: 'User agents',
    icon: 'bi-window',
    blurb:
      'Every HTTP user agent, the software a client says it is, and the clients that sent it. A script or an unusual tool stands out here.',
    source: 'tshark',
    measured: (
      <>
        <p className="mb-2">
          The <code>User-Agent</code> header of every plain-HTTP request, with the clients that sent
          it. Counts are conversations, not requests.
        </p>
        <p className="mb-0">
          Browsers, update services, scripts (<code>curl</code>, <code>python-requests</code>) and
          malware all announce themselves here, but the header is easy to fake: treat it as a claim.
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

function SectionBody({
  section,
  fileId,
  captureEnd,
}: {
  section: SectionKey;
  fileId: string;
  captureEnd: number | null;
}): ReactNode {
  const c = artifactColumns(fileId, captureEnd);
  switch (section) {
    case 'files':
      return <ExtractedFilesPage pane={FILES_PANE} />;
    case 'websites':
      return (
        <ArtifactSection
          fileId={fileId}
          section="websites"
          columns={c.websites}
          searchLabel="Search names"
          noun={['website', 'websites']}
          emptyText="No server names were seen in this capture."
        />
      );
    case 'dns-names':
      return (
        <ArtifactSection
          fileId={fileId}
          section="dns-names"
          columns={c.dns}
          searchLabel="Search names"
          noun={['name', 'names']}
          emptyText="No DNS lookups were seen in this capture."
        />
      );
    case 'web-requests':
      return (
        <ArtifactSection
          fileId={fileId}
          section="web-requests"
          columns={c.web}
          searchLabel="Search paths or servers"
          noun={['path', 'paths']}
          emptyText="No plain-HTTP requests were seen in this capture."
        />
      );
    case 'certificates':
      return (
        <ArtifactSection
          fileId={fileId}
          section="certificates"
          columns={c.certs}
          searchLabel="Search subject, issuer or names"
          noun={['certificate', 'certificates']}
          emptyText="No server certificates were seen. TLS 1.3 encrypts them, so only older handshakes show one."
        />
      );
    case 'credentials':
      return (
        <ArtifactSection
          fileId={fileId}
          section="credentials"
          columns={c.creds}
          rowKey={r => r.id ?? 0}
          searchLabel="Search users or addresses"
          noun={['credential', 'credentials']}
          emptyText="No cleartext logins or password hashes were found in this capture."
        />
      );
    case 'user-agents':
      return (
        <ArtifactSection
          fileId={fileId}
          section="user-agents"
          columns={c.agents}
          searchLabel="Search user agents"
          noun={['user agent', 'user agents']}
          emptyText="No HTTP user agents were seen in this capture."
        />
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
    <div className="flex flex-col gap-4" data-testid="artifacts-page">
      <div>
        <h2 className="h4 mb-1">Artifacts</h2>
        <p className="text-muted-foreground text-sm mb-0">
          Everything this capture revealed, in one place. Pick a section; every address opens its
          conversations.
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
                <Icon name={s.icon} aria-hidden="true" className="artifacts-nav-icon" />
                <span className="grow text-left">{s.label}</span>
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
              <SectionBody
                key={meta.key}
                section={meta.key}
                fileId={fileId}
                captureEnd={captureEnd}
              />
            </ArtifactPane>
          )}
        </div>
      </div>
    </div>
  );
};
