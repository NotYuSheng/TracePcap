import { useEffect, useState } from 'react';
import { Badge, Form } from '@govtechsg/sgds-react';
import { ArtifactPane } from '@/features/artifacts/ArtifactPane';
import { ArtifactTable, type TableColumn } from '@/features/artifacts/ArtifactSection';
import { artifactColumns } from '@/features/artifacts/artifactColumns';
import type { ArtifactColumn } from '@/features/artifacts/ArtifactSection';
import type { ArtifactSectionKey } from '@/features/artifacts/artifactsService';
import {
  networkArtifactsService,
  type ArtifactSeen,
  type NetworkArtifactKey,
  type NetworkArtifactRow,
  type NetworkArtifactSummary,
} from '@/features/artifacts/networkArtifactsService';
import { formatDate, formatNumber } from '@/utils/formatters';
import '@/pages/Artifacts/ArtifactsPage.css';

/** Where a row was seen across the network's captures, and whether it's new in the latest. */
function SeenCell({ seen }: { seen?: ArtifactSeen }) {
  if (!seen) return <span className="text-muted">—</span>;
  // Captures by their date, as the Monitor header names them; the file name when one has no start.
  const name = (s?: ArtifactSeen['first']) =>
    s?.capturedAt ? formatDate(s.capturedAt) : (s?.fileName ?? '—');
  const first = name(seen.first);
  const last = name(seen.last);
  return (
    <span className="text-nowrap">
      {seen.newInLatest && (
        <Badge bg="primary" className="me-1">
          New
        </Badge>
      )}
      {formatNumber(seen.seenIn ?? 0)} of {formatNumber(seen.snapshotCount ?? 0)} captures
      <span className="d-block small text-muted">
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
    key: 'websites',
    label: 'Websites',
    icon: 'bi-globe2',
    noun: ['website', 'websites'],
    searchLabel: 'Search names',
    blurb: "The sites the network's clients reached, across its captures, newest first: a domain the network never reached before stands out at the top.",
    total: s => s.websites,
    fresh: s => s.newWebsites,
  },
  {
    key: 'dns-names',
    label: 'DNS lookups',
    icon: 'bi-signpost-split',
    noun: ['name', 'names'],
    searchLabel: 'Search names',
    blurb: "Every name the network's hosts looked up, across its captures, newest first: a new name with no answer is often malware trying generated domains.",
    total: s => s.dnsNames,
    fresh: s => s.newDnsNames,
  },
  {
    key: 'certificates',
    label: 'Certificates',
    icon: 'bi-patch-check',
    noun: ['certificate', 'certificates'],
    searchLabel: 'Search subjects, issuers and names',
    blurb: "The server certificates seen across the network's captures, newest first: a new certificate on a known server is worth a look.",
    total: s => s.certificates,
    fresh: s => s.newCertificates,
  },
  {
    key: 'user-agents',
    label: 'User agents',
    icon: 'bi-window',
    noun: ['user agent', 'user agents'],
    searchLabel: 'Search user agents',
    blurb: "The HTTP user agents seen across the network's captures, newest first: a new one is often a new tool or script on the network.",
    total: s => s.userAgents,
    fresh: s => s.newUserAgents,
  },
];

const COLUMNS = {
  websites: across<'websites', 'websites'>(c => c.websites, r => r.website),
  certificates: across<'certificates', 'certificates'>(c => c.certs, r => r.certificate),
  'user-agents': across<'user-agents', 'user-agents'>(c => c.agents, r => r.userAgent),
  'dns-names': across<'dns-names', 'dns-names'>(c => c.dns, r => r.dnsName),
};

/**
 * What a monitored network's captures revealed, across its snapshots (#1536): the same sections and
 * design as a capture's Artifacts tab, each row saying which captures it was seen in, with a filter
 * for what's new in the latest capture.
 */
export function NetworkArtifacts({ networkId, snapshotCount }: { networkId: string; snapshotCount: number }) {
  const [section, setSection] = useState<NetworkArtifactKey>('websites');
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
    <div className="d-flex flex-column gap-3" data-testid="network-artifacts">
      <div>
        <h2 className="h4 mb-1">Artifacts</h2>
        <p className="text-muted small mb-0">
          Everything this network&apos;s captures revealed, across all {formatNumber(snapshotCount)} of them.
          Each row says which captures it was seen in{latest ? <>; &ldquo;New&rdquo; means first seen in the latest, {latest}</> : null}.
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
                <i className={`bi ${s.icon} artifacts-nav-icon`} aria-hidden="true" />
                <span className="flex-grow-1 text-start">{s.label}</span>
                {fresh != null && fresh > 0 && (
                  <Badge bg="primary" className="me-1" aria-label={`${fresh} new`}>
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
                  Each capture&apos;s own {meta.noun[1]}, read in place and merged across the network&apos;s
                  captures in their timeline order. <em>Seen</em> says in how many captures it appeared, and
                  the first and last.
                </p>
                <p className="mb-0">
                  <em>New</em> means its first capture is the latest one: the switch above the table keeps only
                  those, so a weekly review starts with what changed. Addresses open the latest capture it was
                  seen in.
                </p>
              </>
            }
          >
            <ArtifactTable<NetworkArtifactRow<typeof meta.key>>
              key={meta.key}
              testId={`network-artifact-section-${meta.key}`}
              sourceKey={`${networkId}|${meta.key}|${newOnly}|${snapshotCount}`}
              fetchPage={p => networkArtifactsService.section(networkId, meta.key, { ...p, newOnly })}
              columns={COLUMNS[meta.key] as TableColumn<NetworkArtifactRow<typeof meta.key>>[]}
              searchLabel={meta.searchLabel}
              emptyText={
                newOnly
                  ? `Nothing new in the latest capture.`
                  : `None of this network's captures had any ${meta.noun[1]}.`
              }
              noun={meta.noun}
              toolbarExtra={
                <Form.Check
                  type="switch"
                  id="network-artifacts-new-only"
                  className="ms-3 mb-0 small"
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
