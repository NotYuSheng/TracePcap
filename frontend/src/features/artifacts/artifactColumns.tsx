import { Link } from 'react-router-dom';
import { Badge } from '@/components/ui/badge';
import { Addresses, HashBadges, OutcomeBadge, When } from './ArtifactCells';
import type { ArtifactColumn } from './ArtifactSection';
import { SecretCell } from './SecretCell';
import { formatBytes, formatDate, formatIpPort, formatNumber, toMs } from '@/utils/formatters';
import { LockIcon } from 'lucide-react';

/*
 * The columns of each Artifacts section (#1528), shared by a capture's Artifacts tab and a monitored
 * network's (#1536). Addresses open their conversations in the capture given.
 */

const list = (xs?: string[]) => (xs && xs.length > 0 ? xs.join(', ') : '—');

/**
 * @param captureEnd when the capture ends (ms): a certificate is "Expired" if it had expired by
 *   then, not merely by today, so an old capture doesn't flag certificates valid at the time.
 */
export function artifactColumns(fileId: string, captureEnd: number | null) {
  const websites: ArtifactColumn<'websites'>[] = [
    {
      header: 'Name',
      cell: r => (
        <span className="artifact-name">
          {r.encrypted && (
            <LockIcon aria-label="Encrypted (TLS)" className="text-muted-foreground mr-1" />
          )}
          {r.name}
        </span>
      ),
    },
    { header: 'Conversations', numeric: true, cell: r => formatNumber(r.conversations ?? 0) },
    {
      header: 'Clients',
      cell: r => <Addresses ips={r.clients ?? []} total={r.clientCount} fileId={fileId} />,
    },
    {
      header: 'Servers',
      cell: r => <Addresses ips={r.servers ?? []} total={r.serverCount} fileId={fileId} />,
    },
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
          <span className="font-mono break-words">{list(r.resolvedTo)}</span>
        ) : (
          <Badge variant="warning">
            {list(r.responseCodes) === '—' ? 'No answer' : list(r.responseCodes)}
          </Badge>
        ),
    },
    {
      header: 'DNS servers',
      cell: r => <Addresses ips={r.servers ?? []} total={r.serverCount} fileId={fileId} />,
    },
  ];
  const web: ArtifactColumn<'web-requests'>[] = [
    { header: 'Server', cell: r => <Addresses ips={r.server ? [r.server] : []} fileId={fileId} /> },
    { header: 'Method', cell: r => r.method ?? '—' },
    { header: 'Path', cell: r => <span className="font-mono break-words">{r.path}</span> },
    { header: 'Requests', numeric: true, cell: r => formatNumber(r.requests ?? 0) },
    { header: 'Status', numeric: true, cell: r => r.topStatus ?? '—' },
    {
      header: 'Errors',
      numeric: true,
      cell: r => {
        const errors = (r.clientErrors ?? 0) + (r.serverErrors ?? 0);
        return errors > 0 ? <span className="text-destructive">{formatNumber(errors)}</span> : '0';
      },
    },
    { header: 'Content type', cell: r => r.contentType ?? '—' },
    { header: 'Server software', cell: r => r.serverSoftware ?? '—' },
  ];
  const certs: ArtifactColumn<'certificates'>[] = [
    {
      header: 'Subject',
      cell: r => (
        <span className="break-words">
          {r.subject ?? '—'}
          {r.selfSigned && (
            <Badge variant="warning" className="ml-1">
              Self-signed
            </Badge>
          )}
        </span>
      ),
    },
    { header: 'Issuer', cell: r => <span className="break-words">{r.issuer ?? '—'}</span> },
    {
      header: 'Valid',
      cell: r => {
        const end = toMs(r.notAfter);
        const expired = end != null && end < (captureEnd ?? Date.now());
        return (
          <span>
            {r.notBefore ? formatDate(r.notBefore) : '?'} –{' '}
            {r.notAfter ? formatDate(r.notAfter) : '?'}
            {expired && (
              <Badge
                variant="danger"
                className="ml-1"
                title="Already expired when this traffic was captured"
              >
                Expired
              </Badge>
            )}
          </span>
        );
      },
    },
    { header: 'Names', cell: r => <span className="break-words">{list(r.sans)}</span> },
    {
      header: 'Key',
      cell: r =>
        [r.keyType, r.keyBits ? `${r.keyBits}-bit` : null].filter(Boolean).join(' ') || '—',
    },
    {
      header: 'Servers',
      cell: r => <Addresses ips={r.servers ?? []} total={r.serverCount} fileId={fileId} />,
    },
    { header: 'Conversations', numeric: true, cell: r => formatNumber(r.conversations ?? 0) },
  ];
  const agents: ArtifactColumn<'user-agents'>[] = [
    {
      header: 'User agent',
      cell: r => <span className="font-mono break-words">{r.userAgent}</span>,
    },
    { header: 'Conversations', numeric: true, cell: r => formatNumber(r.conversations ?? 0) },
    {
      header: 'Clients',
      cell: r => <Addresses ips={r.clients ?? []} total={r.clientCount} fileId={fileId} />,
    },
  ];
  const creds: ArtifactColumn<'credentials'>[] = [
    {
      header: 'Protocol',
      cell: r => (
        <span className="whitespace-nowrap">
          <Badge variant={r.secretKind === 'hash' ? 'dark' : 'secondary'}>{r.protocol}</Badge>{' '}
          <span className="text-sm text-muted-foreground">{r.mechanism}</span>
        </span>
      ),
    },
    {
      header: 'User',
      cell: r => (
        <span className="break-words">
          <span className="font-mono">
            {r.username || <em className="text-muted-foreground">(none)</em>}
          </span>
          {r.anonymous && (
            <Badge
              variant="light"
              className="ml-1"
              title="An anonymous login: its password is usually an email address"
            >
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
    {
      header: 'Worked / crack',
      cell: r =>
        r.secretKind === 'hash' ? <HashBadges row={r} /> : <OutcomeBadge outcome={r.outcome} />,
    },
    {
      header: 'Client',
      cell: r => <Addresses ips={r.clientIp ? [r.clientIp] : []} fileId={fileId} />,
    },
    {
      header: 'Server',
      cell: r => (
        <span>
          {r.serverIp && (
            <Link
              to={`/analysis/${fileId}/conversations?ip=${encodeURIComponent(r.serverIp)}`}
              className="font-mono artifact-ip whitespace-nowrap"
              title={`Conversations of ${r.serverIp}`}
            >
              {formatIpPort(r.serverIp, r.serverPort)}
            </Link>
          )}
          {r.target && <div className="text-sm text-muted-foreground break-words">{r.target}</div>}
        </span>
      ),
    },
    { header: 'Sent', numeric: true, cell: r => formatNumber(r.count ?? 0) },
    { header: 'First seen', cell: r => <When at={r.firstSeen} /> },
  ];
  return { websites, dns, web, certs, agents, creds };
}
