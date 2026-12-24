import {
  clusterApi,
  type WebServerDetail,
  type HttpEndpoint,
} from '@/features/cluster/services/clusterApi';
import type { ServiceTabConfig, ServiceLogInfoField } from './types';
import { wholePercent } from '@/utils/formatters';
import { buttonVariants } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import { ExternalLinkIcon } from 'lucide-react';

function statusClass(status: number | null): string {
  if (status == null) return 'text-muted-foreground';
  if (status >= 500) return 'text-destructive font-semibold';
  if (status >= 400) return 'text-amber-700 dark:text-amber-300 font-semibold';
  return 'text-success';
}

function infoFields(d: WebServerDetail): ServiceLogInfoField[] {
  const fields: ServiceLogInfoField[] = [];
  if (d.serverSoftware) {
    fields.push({
      label: 'Server',
      value: <span style={{ fontFamily: 'monospace' }}>{d.serverSoftware}</span>,
    });
  }
  if (d.contentTypes.length > 0) {
    fields.push({ label: 'Content types', value: d.contentTypes.join(', ') });
  }
  if (d.tls) {
    if (d.tls.sniNames.length > 0) {
      fields.push({
        label: 'TLS SNI names',
        value: <span style={{ fontFamily: 'monospace' }}>{d.tls.sniNames.join(', ')}</span>,
      });
    }
    if (d.tls.subject)
      fields.push({
        label: 'TLS subject',
        value: <span style={{ fontFamily: 'monospace' }}>{d.tls.subject}</span>,
      });
    if (d.tls.issuer)
      fields.push({
        label: 'TLS issuer',
        value: <span style={{ fontFamily: 'monospace' }}>{d.tls.issuer}</span>,
      });
    if (d.tls.ja3s)
      fields.push({
        label: 'JA3S',
        value: <span style={{ fontFamily: 'monospace' }}>{d.tls.ja3s}</span>,
      });
  }
  return fields;
}

/**
 * Web/API server tab for the node modal: lists the cleartext HTTP endpoints the host served (method,
 * path, status, content type) plus server-level detail (software, content types, TLS metadata) and a
 * banner when client-error (4xx) rates suggest endpoint enumeration. Registered for both the `api`
 * and `web` roles.
 */
export const webServiceTab: ServiceTabConfig<WebServerDetail, HttpEndpoint> = {
  role: 'web',
  label: 'HTTP',
  icon: 'bi-globe',

  fetchDetail: (fileId, ip) => clusterApi.getWebServerDetail(fileId, ip),
  getRows: d => d.endpoints,
  getSummary: d =>
    d.totalRequests === 0
      ? 'No cleartext HTTP requests observed (HTTPS endpoints are encrypted).'
      : `${d.successCount} ok / ${d.clientErrorCount} 4xx / ${d.serverErrorCount} 5xx (${wholePercent(d.clientErrorRatio)}% client errors)`,
  getBanner: d =>
    d.suspicious
      ? 'Possible endpoint enumeration / scanning detected — this server returned an unusually high rate of client errors (4xx).'
      : null,
  getInfoFields: infoFields,

  // A red edge for endpoints that mostly returned client errors (4xx).
  rowTone: row =>
    row.clientErrorCount > row.successCount + row.serverErrorCount ? 'danger' : undefined,

  columns: [
    {
      header: 'Method',
      slot: 'lead',
      cell: row => <span className="font-semibold">{row.method ?? '—'}</span>,
    },
    { header: 'Path', slot: 'title', cell: row => <span className="font-mono">{row.path}</span> },
    {
      header: 'Status',
      cell: row => <span className={statusClass(row.topStatus)}>{row.topStatus ?? '—'}</span>,
    },
    {
      header: 'Content-Type',
      cell: row => row.contentType ?? <span className="text-muted-foreground">—</span>,
    },
    { header: 'Count', slot: 'aside', cell: row => `×${row.requestCount.toLocaleString()}` },
    {
      header: 'Packets',
      cell: (row, ctx) => {
        if (row.requestFrame == null && row.responseFrame == null) {
          return <span className="text-muted-foreground">—</span>;
        }
        return (
          <span className="flex gap-2">
            {row.requestFrame != null && (
              <button
                type="button"
                className={cn(buttonVariants({ variant: 'link', size: 'sm' }), 'p-0')}
                title="View the request packet"
                onClick={() => ctx.openPacket(row.requestFrame!)}
              >
                <ExternalLinkIcon className="mr-1" aria-hidden="true" />
                Req
              </button>
            )}
            {row.responseFrame != null && (
              <button
                type="button"
                className={cn(buttonVariants({ variant: 'link', size: 'sm' }), 'p-0')}
                title="View the response packet"
                onClick={() => ctx.openPacket(row.responseFrame!)}
              >
                <ExternalLinkIcon className="mr-1" aria-hidden="true" />
                Resp
              </button>
            )}
          </span>
        );
      },
    },
  ],
};
