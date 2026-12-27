import { useEffect, useState } from 'react';
import { Badge } from '@/components/ui/badge';
import { Check } from '@components/common/Check';
import { ArtifactPane } from '@/features/artifacts/ArtifactPane';
import { ArtifactTable, type TableColumn } from '@/features/artifacts/ArtifactSection';
import { artifactColumns } from '@/features/artifacts/artifactColumns';
import { OutcomeBadge } from '@/features/artifacts/ArtifactCells';
import { NetworkSecretCell } from '@/features/artifacts/NetworkSecretCell';
import type { ArtifactColumn } from '@/features/artifacts/ArtifactSection';
import type { ArtifactSectionKey } from '@/features/artifacts/artifactsService';
import {
  networkArtifactsService,
  type ArtifactSeen,
  type NetworkArtifactKey,
  type NetworkArtifactRow,
  type NetworkArtifactSummary,
} from '@/features/artifacts/networkArtifactsService';
import { formatBytes, formatDate, formatIpPort, formatNumber } from '@/utils/formatters';
import '@/pages/Artifacts/ArtifactsPage.css';
import { Icon } from '@components/common/Icon';

/** Where a row was seen across the network's captures, and whether it's new in the latest. */
function SeenCell({ seen }: { seen?: ArtifactSeen }) {
  if (!seen) return <span className="text-muted-foreground">—</span>;
  // Captures by their date, as the Monitor header names them; the file name when one has no start.
  const name = (s?: ArtifactSeen['first']) =>
    s?.capturedAt ? formatDate(s.capturedAt) : (s?.fileName ?? '—');
  const first = name(seen.first);
  const last = name(seen.last);
  return (
    <span className="whitespace-nowrap">
      {seen.newInLatest && (
        <Badge variant="primary" className="mr-1">
          New
        </Badge>
      )}
      {formatNumber(seen.seenIn ?? 0)} of {formatNumber(seen.snapshotCount ?? 0)} captures
      <span className="block text-sm text-muted-foreground">
        first {first}
        {last !== first && <> · last {last}</>}
      </span>
    </span>
  );
}

/**
 * A capture section's columns for network rows: each cell is the capture column applied to the
 * row's own artifact, with its addresses opening the latest capture it was seen in.
 */
function across<K extends ArtifactSectionKey, N extends NetworkArtifactKey>(
  pick: (cols: ReturnType<typeof artifactColumns>) => ArtifactColumn<K>[],
  inner: (row: NetworkArtifactRow<N>) => Parameters<ArtifactColumn<K>['cell']>[0] | undefined
): TableColumn<NetworkArtifactRow<N>>[] {
  const headers = pick(artifactColumns('', null));
  const [name, ...rest] = headers.map((h, i) => ({
    header: h.header,
    numeric: h.numeric,
    cell: (row: NetworkArtifactRow<N>) => {
      const a = inner(row);
      if (!a) return null;
      const cols = pick(artifactColumns(row.seen?.last?.fileId ?? '', null));
      return cols[i].cell(a);
    },
  }));
  return [name, { header: 'Seen', cell: row => <SeenCell seen={row.seen} /> }, ...rest];
}

/** A long value cut to `max` characters, with an ellipsis. */
const shorten = (v: string, max: number) => (v.length > max ? `${v.slice(0, max - 1)}…` : v);

/** Files have no capture-page columns to borrow (their page is its own): these are theirs. */
const FILE_COLUMNS: TableColumn<NetworkArtifactRow<'files'>>[] = [
  {
    header: 'Name',
    cell: r => {
      const f = r.file;
      const others = (f?.nameCount ?? 0) - 1;
      return (
        <span className="artifact-name break-words">
          {f?.names?.[0] ?? '—'}
          {others > 0 && (
            <span className="text-muted-foreground text-sm">
              {' '}
              +{formatNumber(others)} other names
            </span>
          )}
          {f?.malicious && (
            <span className="block">
              <Badge variant="danger">Malicious</Badge>
              {f.scanDetail && <span className="text-sm ml-1">{f.scanDetail}</span>}
            </span>
          )}
        </span>
      );
    },
  },
  { header: 'Seen', cell: r => <SeenCell seen={r.seen} /> },
  { header: 'Type', cell: r => r.file?.mimeType ?? '—' },
  {
    header: 'Size',
    numeric: true,
    cell: r => (
      <span className="whitespace-nowrap">
        {r.file?.size != null ? formatBytes(r.file.size) : '—'}
      </span>
    ),
  },
  { header: 'Copies', numeric: true, cell: r => formatNumber(r.file?.copies ?? 0) },
  {
    header: 'From',
    cell: r =>
      r.file?.sourceUrl ? (
        <span className="inline-block font-mono text-sm break-words" style={{ minWidth: '14rem' }}>
          {shorten(r.file.sourceUrl, 48)}
        </span>
      ) : (
        '—'
      ),
  },
  {
    // The first 16 characters tell files apart at a glance; search matches the whole hash.
    header: 'SHA-256',
    cell: r => (
      <span className="font-mono text-sm whitespace-nowrap">
        {r.file?.sha256 ? shorten(r.file.sha256, 16) : '—'}
      </span>
    ),
  },
];

interface SectionMeta {
  key: NetworkArtifactKey;
  label: string;
  icon: string;
  noun: [string, string];
  searchLabel: string;
  blurb: string;
  total: (s: NetworkArtifactSummary) => number | undefined;
  fresh: (s: NetworkArtifactSummary) => number | undefined;
}

const SECTIONS: SectionMeta[] = [
  {
    key: 'files',
    label: 'Files',
    icon: 'bi-file-earmark-arrow-down',
    noun: ['file', 'files'],
    searchLabel: 'Search names, types and hashes',
    blurb:
      "The files the network's captures carried, one row per contents: a file downloaded again is one row seen in several captures. Anything a scan flagged comes first.",
    total: s => s.files,
    fresh: s => s.newFiles,
  },
  {
    key: 'credentials',
    label: 'Credentials',
    icon: 'bi-key',
    noun: ['login', 'logins'],
    searchLabel: 'Search users or addresses',
    blurb:
      "The logins the network's captures sent in the clear, and password hashes, across its captures, working ones first. One row per user and server: a password that changed shows as several different ones. Secrets stay hidden until someone allowed to sees them; each reveal is audited.",
    total: s => s.credentials,
    fresh: s => s.newCredentials,
  },
  {
    key: 'websites',
    label: 'Websites',
    icon: 'bi-globe2',
    noun: ['website', 'websites'],
    searchLabel: 'Search names',
    blurb:
      "The sites the network's clients reached, across its captures, newest first: a domain the network never reached before stands out at the top.",
    total: s => s.websites,
    fresh: s => s.newWebsites,
  },
  {
    key: 'dns-names',
    label: 'DNS lookups',
    icon: 'bi-signpost-split',
    noun: ['name', 'names'],
    searchLabel: 'Search names',
    blurb:
      "Every name the network's hosts looked up, across its captures, newest first: a new name with no answer is often malware trying generated domains.",
    total: s => s.dnsNames,
    fresh: s => s.newDnsNames,
  },
  {
    key: 'web-requests',
    label: 'Web requests',
    icon: 'bi-arrow-left-right',
    noun: ['path', 'paths'],
    searchLabel: 'Search paths and servers',
    blurb:
      "Every path the network's plain-HTTP servers served, across its captures, newest first: a new admin page or a burst of errors on one stands out.",
    total: s => s.webRequests,
    fresh: s => s.newWebRequests,
  },
  {
    key: 'certificates',
    label: 'Certificates',
    icon: 'bi-patch-check',
    noun: ['certificate', 'certificates'],
    searchLabel: 'Search subjects, issuers and names',
    blurb:
      "The server certificates seen across the network's captures, newest first: a new certificate on a known server is worth a look.",
    total: s => s.certificates,
    fresh: s => s.newCertificates,
  },
  {
    key: 'user-agents',
    label: 'User agents',
    icon: 'bi-window',
    noun: ['user agent', 'user agents'],
    searchLabel: 'Search user agents',
    blurb:
      "The HTTP user agents seen across the network's captures, newest first: a new one is often a new tool or script on the network.",
    total: s => s.userAgents,
    fresh: s => s.newUserAgents,
  },
];

type CredentialRow = NetworkArtifactRow<'credentials'>;

/** A login row's identity: a revealed row keeps its secrets when the page changes around it. */
const credentialRowKey = (r: unknown) => {
  const c = (r as CredentialRow).credential;
  return `${c?.protocol}|${c?.serverIp}|${c?.serverPort}|${c?.username}|${c?.secretKind}`;
};

/** A network's logins: built per network, since revealing one asks that network. */
function credentialColumns(networkId: string): TableColumn<CredentialRow>[] {
  return [
    {
      header: 'Protocol',
      cell: r => (
        <span className="whitespace-nowrap">
          <Badge variant="primary">{r.credential?.protocol}</Badge>
          <span className="text-sm text-muted-foreground ml-1">
            {(r.credential?.mechanisms ?? []).join(', ')}
          </span>
        </span>
      ),
    },
    {
      header: 'User',
      cell: r => (
        <span className="inline-block break-words" style={{ minWidth: '7rem' }}>
          {r.credential?.username}
        </span>
      ),
    },
    {
      header: 'Secret',
      cell: r => {
        const c = r.credential;
        if (!c) return null;
        return (
          <NetworkSecretCell
            networkId={networkId}
            kind={c.secretKind}
            distinct={c.distinctSecrets ?? 1}
            login={{
              protocol: c.protocol ?? '',
              serverIp: c.serverIp ?? '',
              serverPort: c.serverPort ?? 0,
              username: c.username ?? '',
              secretKind: c.secretKind ?? 'password',
            }}
          />
        );
      },
    },
    {
      header: 'Worked / crack',
      cell: r =>
        r.credential?.secretKind === 'hash' ? (
          <span className="text-sm whitespace-nowrap">
            {r.credential.hashType}
            {r.credential.hashcatMode != null && <> · hashcat {r.credential.hashcatMode}</>}
          </span>
        ) : (
          <OutcomeBadge outcome={r.credential?.outcome} />
        ),
    },
    { header: 'Seen', cell: r => <SeenCell seen={r.seen} /> },
    {
      header: 'Server',
      cell: r => (
        <span className="font-mono text-sm whitespace-nowrap">
          {formatIpPort(r.credential?.serverIp ?? '', r.credential?.serverPort ?? 0)}
        </span>
      ),
    },
    {
      header: 'Clients',
      cell: r => {
        const shown = r.credential?.clients ?? [];
        const more = (r.credential?.clientCount ?? shown.length) - shown.length;
        return (
          <span className="font-mono text-sm">
            {shown.join(', ') || '—'}
            {more > 0 && <span className="text-muted-foreground"> +{formatNumber(more)}</span>}
          </span>
        );
      },
    },
    { header: 'Sent', numeric: true, cell: r => formatNumber(r.credential?.sent ?? 0) },
  ];
}

const COLUMNS = {
  websites: across<'websites', 'websites'>(
    c => c.websites,
    r => r.website
  ),
  certificates: across<'certificates', 'certificates'>(
    c => c.certs,
    r => r.certificate
  ),
  'user-agents': across<'user-agents', 'user-agents'>(
    c => c.agents,
    r => r.userAgent
  ),
  'dns-names': across<'dns-names', 'dns-names'>(
    c => c.dns,
    r => r.dnsName
  ),
  'web-requests': across<'web-requests', 'web-requests'>(
    c => c.web,
    r => r.webRequest
  ),
  files: FILE_COLUMNS,
};

/**
 * What a monitored network's captures revealed, across its snapshots (#1536): the same sections and
 * design as a capture's Artifacts tab, each row saying which captures it was seen in, with a filter
 * for what's new in the latest capture.
 */
export function NetworkArtifacts({
  networkId,
  snapshotCount,
}: {
  networkId: string;
  snapshotCount: number;
}) {
  const [section, setSection] = useState<NetworkArtifactKey>('files');
  const [newOnly, setNewOnly] = useState(false);
  const [summary, setSummary] = useState<NetworkArtifactSummary | null>(null);

  useEffect(() => {
    let alive = true;
    networkArtifactsService
      .summary(networkId)
      .then(s => {
        if (alive) setSummary(s);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [networkId, snapshotCount]);

  const meta = SECTIONS.find(s => s.key === section)!;
  const latest = summary?.latest
    ? summary.latest.capturedAt
      ? `the ${formatDate(summary.latest.capturedAt)} capture`
      : summary.latest.fileName
    : undefined;

  return (
    <div className="flex flex-col gap-4" data-testid="network-artifacts">
      <div>
        <h2 className="h4 mb-1">Artifacts</h2>
        <p className="text-muted-foreground text-sm mb-0">
          Everything this network&apos;s captures revealed, across all {formatNumber(snapshotCount)}{' '}
          of them. Each row says which captures it was seen in
          {latest ? <>; &ldquo;New&rdquo; means first seen in the latest, {latest}</> : null}.
        </p>
      </div>
      <div className="artifacts-layout">
        <nav className="artifacts-nav" aria-label="Network artifact sections">
          {SECTIONS.map(s => {
            const total = summary ? s.total(summary) : undefined;
            const fresh = summary ? s.fresh(summary) : undefined;
            const active = s.key === section;
            return (
              <button
                key={s.key}
                type="button"
                aria-current={active ? 'page' : undefined}
                onClick={() => setSection(s.key)}
                className={`artifacts-nav-link${active ? ' active' : ''}`}
              >
                <Icon name={s.icon} aria-hidden="true" className="artifacts-nav-icon" />
                <span className="grow text-left">{s.label}</span>
                {s.key === 'files' && (summary?.maliciousFiles ?? 0) > 0 && (
                  <Badge
                    variant="danger"
                    className="mr-1"
                    aria-label={`${summary?.maliciousFiles} malicious`}
                  >
                    {formatNumber(summary?.maliciousFiles ?? 0)} malicious
                  </Badge>
                )}
                {fresh != null && fresh > 0 && (
                  <Badge variant="primary" className="mr-1" aria-label={`${fresh} new`}>
                    +{formatNumber(fresh)}
                  </Badge>
                )}
                {total != null && <span className="artifacts-count">{formatNumber(total)}</span>}
              </button>
            );
          })}
        </nav>
        <div className="artifacts-body">
          <ArtifactPane
            id={`network-artifact-${meta.key}`}
            icon={meta.icon}
            title={meta.label}
            count={summary ? meta.total(summary) : null}
            blurb={meta.blurb}
            source="tshark"
            measuredTitle={`How the ${meta.noun[1]} are tracked across captures`}
            measured={
              <>
                <p className="mb-2">
                  Each capture&apos;s own {meta.noun[1]}, read in place and merged across the
                  network&apos;s captures in their timeline order. <em>Seen</em> says in how many
                  captures it appeared, and the first and last.
                </p>
                <p className="mb-0">
                  <em>New</em> means its first capture is the latest one: the switch above the table
                  keeps only those, so a weekly review starts with what changed. Addresses open the
                  latest capture it was seen in.
                </p>
              </>
            }
          >
            <ArtifactTable<NetworkArtifactRow<typeof meta.key>>
              key={meta.key}
              testId={`network-artifact-section-${meta.key}`}
              sourceKey={`${networkId}|${meta.key}|${newOnly}|${snapshotCount}`}
              fetchPage={p =>
                networkArtifactsService.section(networkId, meta.key, { ...p, newOnly })
              }
              columns={
                (meta.key === 'credentials'
                  ? credentialColumns(networkId)
                  : COLUMNS[meta.key]) as TableColumn<NetworkArtifactRow<typeof meta.key>>[]
              }
              rowKey={meta.key === 'credentials' ? credentialRowKey : undefined}
              searchLabel={meta.searchLabel}
              emptyText={
                newOnly
                  ? `Nothing new in the latest capture.`
                  : `None of this network's captures had any ${meta.noun[1]}.`
              }
              noun={meta.noun}
              toolbarExtra={
                <Check
                  type="switch"
                  id="network-artifacts-new-only"
                  className="ml-4 mb-0 text-sm"
                  label="New in the latest capture"
                  checked={newOnly}
                  onChange={e => setNewOnly(e.target.checked)}
                />
              }
            />
          </ArtifactPane>
        </div>
      </div>
    </div>
  );
}
