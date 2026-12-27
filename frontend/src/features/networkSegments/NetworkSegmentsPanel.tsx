import { useEffect, useState } from 'react';
import { Alert } from '@components/common/Alert';
import { IPV6_LINK_LOCAL_NETWORK } from '@/utils/ipClassification';
import {
  networkSegmentService,
  type NetworkSegment,
  type NetworkSegmentOverlap,
  type NetworkSegments,
} from './networkSegmentService';
import { buttonVariants } from '@/components/ui/button';
import { cn } from '@/lib/utils';

const CLIENTS_SHOWN = 8;

/** 3600 → "1 h", 86400 → "1 day". */
export function leaseText(seconds: number): string {
  if (seconds % 86400 === 0) return `${seconds / 86400} day${seconds === 86400 ? '' : 's'}`;
  if (seconds % 3600 === 0) return `${seconds / 3600} h`;
  if (seconds % 60 === 0) return `${seconds / 60} min`;
  return `${seconds} s`;
}

/**
 * Two or more networks using the same range in one capture (#462): two sites or two VLANs both on
 * 192.168.1.0/24, or two IPv6 links reusing a link-local address (#1357). Shown only then. Says what told them apart and which addresses are on both,
 * since each of those is a different machine per network.
 */
export function NetworkSegmentsPanel({ fileId }: { fileId: string }) {
  const [data, setData] = useState<NetworkSegments | null>(null);

  useEffect(() => {
    let alive = true;
    networkSegmentService
      .get(fileId)
      .then(d => {
        if (alive) setData(d);
      })
      .catch(() => {
        if (alive) setData(null);
      });
    return () => {
      alive = false;
    };
  }, [fileId]);

  if (!data || data.overlaps.length === 0) return null;
  const byKey = new Map(data.segments.map(s => [s.key, s]));

  return (
    <div className="mt-6" data-testid="network-segments">
      {data.overlaps.map(o => (
        <Overlap
          key={o.segmentKeys.join('+')}
          overlap={o}
          segments={o.segmentKeys.map(k => byKey.get(k)!).filter(Boolean)}
        />
      ))}
    </div>
  );
}

function Overlap({
  overlap,
  segments,
}: {
  overlap: NetworkSegmentOverlap;
  segments: NetworkSegment[];
}) {
  const byVlan = segments.every(s => s.vlanId != null);
  // Networks that share only this reuse link-local addresses (#1357).
  const linkLocal = overlap.cidr === IPV6_LINK_LOCAL_NETWORK;
  return (
    <div className="rounded-xl border bg-card text-card-foreground shadow-sm">
      <div className="p-5">
        <h5 className="mb-1">
          {linkLocal
            ? `${segments.length} networks reuse IPv6 link-local addresses`
            : `${segments.length} networks share ${overlap.cidr ?? 'one range'}`}
        </h5>
        <p className="text-muted-foreground text-sm mb-4">
          {linkLocal
            ? `This capture holds ${segments.length} separate networks. Every IPv6 link has its own link-local addresses (fe80::/10), so the same one on two links, as two routers both at fe80::1, is two machines.`
            : `This capture holds ${segments.length} separate networks that use the same addresses, as two sites or two VLANs can.`}{' '}
          They were told apart by {byVlan ? 'their VLAN tags and ' : ''}the DHCP server or IPv6
          router on each.
        </p>

        <div className="grid grid-cols-12 gap-4 mb-4">
          {segments.map(s => (
            <div key={s.key} className="col-span-12 md:col-span-6" data-testid="network-segment">
              <div className="border rounded p-4 h-full text-sm">
                <h6 className="mb-2">{s.label}</h6>
                <dl className="grid grid-cols-12 gap-x-6 mb-2" style={{ rowGap: 2 }}>
                  {s.vlanId != null && (
                    <>
                      <dt className="col-span-5 text-muted-foreground font-normal">VLAN</dt>
                      <dd className="col-span-7 mb-0">{s.vlanId}</dd>
                    </>
                  )}
                  {s.routers.length > 0 && (
                    <>
                      <dt className="col-span-5 text-muted-foreground font-normal">Router</dt>
                      <dd className="col-span-7 mb-0 font-mono">{s.routers.join(', ')}</dd>
                    </>
                  )}
                  {s.prefixes && s.prefixes.length > 0 && (
                    <>
                      <dt className="col-span-5 text-muted-foreground font-normal">IPv6 prefix</dt>
                      <dd className="col-span-7 mb-0 font-mono">{s.prefixes.join(', ')}</dd>
                    </>
                  )}
                  {s.routerMacs && s.routerMacs.length > 0 && (
                    <>
                      <dt className="col-span-5 text-muted-foreground font-normal">
                        IPv6 router MAC
                      </dt>
                      <dd className="col-span-7 mb-0 font-mono">{s.routerMacs.join(', ')}</dd>
                    </>
                  )}
                  {s.serverMac && (
                    <>
                      <dt className="col-span-5 text-muted-foreground font-normal">
                        DHCP server MAC
                      </dt>
                      <dd className="col-span-7 mb-0 font-mono">{s.serverMac}</dd>
                    </>
                  )}
                  {s.domains.length > 0 && (
                    <>
                      <dt className="col-span-5 text-muted-foreground font-normal">Domain</dt>
                      <dd className="col-span-7 mb-0">{s.domains.join(', ')}</dd>
                    </>
                  )}
                  {s.leaseSeconds.length > 0 && (
                    <>
                      <dt className="col-span-5 text-muted-foreground font-normal">Lease time</dt>
                      <dd className="col-span-7 mb-0">
                        {s.leaseSeconds.map(leaseText).join(', ')}
                      </dd>
                    </>
                  )}
                </dl>
                <Clients segment={s} />
              </div>
            </div>
          ))}
        </div>

        {overlap.sharedAddresses.length > 0 && (
          <Alert
            variant="warning"
            className="text-sm py-2 mb-0"
            data-testid="network-segments-shared"
          >
            <strong>
              {overlap.sharedAddresses.length} address
              {overlap.sharedAddresses.length === 1 ? ' is' : 'es are'} used on more than one of
              these networks:
            </strong>{' '}
            <span className="font-mono">{overlap.sharedAddresses.join(', ')}</span>. Each is a
            different machine on each network, and TracePcap keeps them apart: one device per
            network, with its own node in the graph, its own classification and its own labels.
          </Alert>
        )}
      </div>
    </div>
  );
}

function Clients({ segment }: { segment: NetworkSegment }) {
  const [all, setAll] = useState(false);
  const shown = all ? segment.clients : segment.clients.slice(0, CLIENTS_SHOWN);
  return (
    <div>
      <div className="text-muted-foreground mb-1">
        {segment.clients.length} DHCP client{segment.clients.length === 1 ? '' : 's'}
      </div>
      <ul className="list-none pl-0 mb-0">
        {shown.map(c => (
          <li key={c.mac}>
            <span className="font-mono">{c.ip}</span>
            {c.hostname && <> · {c.hostname}</>}
            <span className="text-muted-foreground font-mono"> · {c.mac}</span>
          </li>
        ))}
      </ul>
      {segment.clients.length > CLIENTS_SHOWN && (
        <button
          type="button"
          className={cn(buttonVariants({ variant: 'link', size: 'sm' }), 'p-0')}
          onClick={() => setAll(a => !a)}
        >
          {all ? 'Show fewer' : `Show all ${segment.clients.length}`}
        </button>
      )}
    </div>
  );
}
