import { Link } from 'react-router-dom';
import { Badge } from '@govtechsg/sgds-react';
import type { ArtifactRow } from './artifactsService';
import { formatClock, formatDate, formatDateTime, formatNumber } from '@/utils/formatters';

/* The cells the Artifacts sections' columns are built from (#1528). */

/** A handful of addresses, each opening its conversations; "+N" when there are more. */
export function Addresses({ ips, total, fileId }: { ips: string[]; total?: number; fileId: string }) {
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
export function HashBadges({ row }: { row: ArtifactRow<'credentials'> }) {
  return (
    <span className="d-inline-flex flex-wrap gap-1">
      {row.hashcatMode != null && (
        <Badge bg="info" text="dark">
          hashcat {row.hashcatMode}
        </Badge>
      )}
      {row.salted && (
        <Badge bg="light" text="dark">
          Salted
        </Badge>
      )}
    </span>
  );
}

/** Whether the server took the login: a working password in the clear is the finding. */
export function OutcomeBadge({ outcome }: { outcome?: string }) {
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
export function When({ at }: { at?: string }) {
  if (!at) return <span className="text-muted">—</span>;
  return (
    <span className="text-nowrap" title={formatDateTime(at)}>
      {formatDate(at)}
      <span className="d-block small text-muted">{formatClock(at, { zone: true })}</span>
    </span>
  );
}
