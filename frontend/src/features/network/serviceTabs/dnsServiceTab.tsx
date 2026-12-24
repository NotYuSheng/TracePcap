import {
  clusterApi,
  type DnsQueryLogResponse,
  type DnsQueryEntry,
} from '@/features/cluster/services/clusterApi';
import type { ServiceTabConfig } from './types';
import { IpList } from './IpList';
import { wholePercent } from '@/utils/formatters';
import { buttonVariants } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { ExternalLinkIcon } from 'lucide-react';

/**
 * DNS query-log tab for the node modal (#362). Shown for hosts whose `serviceRoles` include "dns".
 * Lists the domains the DNS server resolved, which failed, and (if abnormal) a tunnelling/DGA banner.
 */
export const dnsServiceTab: ServiceTabConfig<DnsQueryLogResponse, DnsQueryEntry> = {
  role: 'dns',
  label: 'DNS',
  icon: 'bi-hdd-network',

  fetchDetail: (fileId, ip) => clusterApi.getDnsQueryLog(fileId, ip),
  getRows: d => d.entries,
  getSummary: d =>
    `${d.resolvedCount} resolved / ${d.failedCount} failed (${wholePercent(d.nxdomainRatio)}% NXDOMAIN)`,
  getBanner: d =>
    d.suspicious
      ? 'Possible DNS tunnelling or domain-generation algorithm detected — this server returned an unusually high share of NXDOMAIN responses.'
      : null,

  // Unresolvable queries get a red edge.
  rowTone: row => (row.resolvable ? undefined : 'danger'),

  columns: [
    {
      header: 'Domain',
      slot: 'title',
      cell: row => <span className="font-mono">{row.queryName}</span>,
    },
    { header: 'Type', cell: row => row.queryType ?? '—' },
    {
      header: 'Response',
      cell: row => (
        <span className={row.resolvable ? 'text-success' : 'text-destructive font-semibold'}>
          {row.responseCode ?? '—'}
        </span>
      ),
    },
    {
      header: 'Resolved IPs',
      cell: row =>
        row.resolvedIps.length > 0 ? (
          <IpList ips={row.resolvedIps} />
        ) : (
          <span className="text-muted-foreground">—</span>
        ),
    },
    { header: 'Count', slot: 'aside', cell: row => `×${row.queryCount.toLocaleString()}` },
    {
      header: 'Packet',
      cell: (row, ctx) =>
        row.frame != null ? (
          <button
            type="button"
            className={cn(buttonVariants({ variant: 'link', size: 'sm' }), 'p-0')}
            title="View this DNS response packet"
            onClick={() => ctx.openPacket(row.frame!)}
          >
            #{row.frame}
            <ExternalLinkIcon aria-hidden="true" className="ml-1" />
          </button>
        ) : (
          <span className="text-muted-foreground">—</span>
        ),
    },
  ],
};
