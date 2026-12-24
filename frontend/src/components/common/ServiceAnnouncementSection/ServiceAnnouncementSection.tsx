import { useEffect, useState, type ReactNode } from 'react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { InfoPopover } from '@components/common/InfoPopover';
import { EscapableOverlayTrigger } from '@components/common/EscapableOverlayTrigger';
import { conversationService } from '@/features/conversation/services/conversationService';
import type { ServiceAnnouncement } from '@/features/conversation/types';
import { plural } from '@/utils/formatters';
import { InfoIcon, TriangleAlertIcon } from 'lucide-react';

interface Props {
  fileId: string;
  ip: string;
}

/** Raw details shown at most; the rest are in the API. */
const MAX_DETAILS = 12;

const DETAIL_LABEL: Record<string, string> = {
  server: 'Server',
  location: 'Description at',
  usn: 'UUID',
  xaddrs: 'Service at',
  'onvif-hardware': 'Hardware',
  'onvif-name': 'Name',
  'onvif-location': 'Location',
  'onvif-type': 'Type',
  os: 'OS',
  'os-version': 'OS version',
  comment: 'Comment',
  'server-type': 'Server type',
  sysdescr: 'Description',
  sysname: 'Name',
  syslocation: 'Location',
  community: 'Community',
  'set-requests': 'Writes (SetRequest)',
  'router-id': 'Router ID',
};

function AboutButton() {
  const popover = (
    <InfoPopover
      id="info-service-announcements"
      kind="How it works"
      title="What devices announce"
      source="the device, unchecked"
      docs="features/service-announcements"
    >
      <p className="mb-2">
        Printers, TVs, speakers, cameras and computers advertise themselves on the local network so
        others can find them (mDNS, SSDP, WS-Discovery): the services they offer, and often their
        model and name. Windows hosts announce their name, version and roles (NetBIOS), and an SNMP
        agent answers with its description, name and location.
      </p>
      <p className="mb-0">
        The device says this about itself and nothing checks it. What its services say it is votes
        for its type; change that from this host&apos;s identity above.
      </p>
    </InfoPopover>
  );
  return (
    <EscapableOverlayTrigger trigger="click" placement="left" overlay={popover}>
      <Button
        variant="link"
        type="button"
        className="p-0 text-muted-foreground ml-2"
        style={{ lineHeight: 1 }}
        aria-label="About what devices announce"
      >
        <InfoIcon aria-hidden="true" style={{ fontSize: '0.9rem' }} />
      </Button>
    </EscapableOverlayTrigger>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="col-span-4 font-normal text-muted-foreground">{label}</dt>
      <dd className="col-span-8 mb-1 break-words">{children}</dd>
    </>
  );
}

function Announcement({ a }: { a: ServiceAnnouncement }) {
  // The labelled keys first (server, location, ONVIF's), then the rest by name: a stable order.
  // NetBIOS's OS and SNMP's description already show as the model row (an mDNS os key doesn't).
  const shownAsModel = a.protocol === 'NetBIOS' ? 'os' : a.protocol === 'SNMP' ? 'sysdescr' : null;
  const details = Object.entries(a.details ?? {})
    .filter(([k]) => k !== shownAsModel)
    .sort(
      ([x], [y]) =>
        Number(!(x in DETAIL_LABEL)) - Number(!(y in DETAIL_LABEL)) || x.localeCompare(y)
    )
    .slice(0, MAX_DETAILS);
  return (
    <div className="mb-4" data-testid="service-announcement">
      <div className="flex items-center gap-2 mb-1 flex-wrap">
        <Badge variant="secondary">{a.protocol}</Badge>
        {a.kind && (
          <Badge variant="light" className="border font-normal">
            {a.kind}
          </Badge>
        )}
        {a.name && <strong className="break-words">{a.name}</strong>}
      </div>
      {a.protocol === 'SNMP' && (a.details?.community || a.details?.['set-requests']) && (
        <p className="text-sm text-amber-700 dark:text-amber-300 mb-1" data-testid="snmp-warning">
          <TriangleAlertIcon aria-hidden="true" className="mr-1" />
          {[
            a.details?.['set-requests'] ? 'Something wrote to it over SNMP' : null,
            a.details?.community ? 'its community string travels in clear text (v1/v2c)' : null,
          ]
            .filter(Boolean)
            .join(', and ')}
          .
        </p>
      )}
      <dl className="grid grid-cols-12 gap-x-6 text-sm mb-0">
        {a.model && (
          <Row
            label={
              a.protocol === 'SNMP' ? 'Description' : a.protocol === 'NetBIOS' ? 'OS' : 'Model'
            }
          >
            {a.model}
          </Row>
        )}
        {a.services.length > 0 && (
          <Row
            label={
              a.protocol === 'NetBIOS'
                ? 'Roles'
                : a.protocol === 'OSPF' || a.protocol === 'EIGRP'
                  ? 'Routing'
                  : 'Advertises'
            }
          >
            {a.services.map(s => (
              <code key={s} className="mr-2">
                {s}
              </code>
            ))}
          </Row>
        )}
        {details.map(([k, v]) => (
          <Row key={k} label={DETAIL_LABEL[k] ?? k}>
            {v}
          </Row>
        ))}
        <Row label="Seen">{plural(a.seen, 'announcement')}</Row>
      </dl>
    </div>
  );
}

/**
 * What this host advertised it is over mDNS / DNS-SD, SSDP and WS-Discovery (#1458, #343, #1460):
 * its kind, model, name and services. Shows nothing for a host that advertised nothing.
 */
export function ServiceAnnouncementSection({ fileId, ip }: Props) {
  // Keyed by the capture and host it was read for, so a stale read never shows.
  const [read, setRead] = useState<{
    fileId: string;
    ip: string;
    items: ServiceAnnouncement[];
  } | null>(null);

  useEffect(() => {
    let alive = true;
    conversationService
      .getServiceAnnouncements(fileId, ip)
      .then(items => {
        if (alive) setRead({ fileId, ip, items });
      })
      .catch(() => {
        if (alive) setRead({ fileId, ip, items: [] });
      });
    return () => {
      alive = false;
    };
  }, [fileId, ip]);

  const items = read?.ip === ip && read.fileId === fileId ? read.items : [];
  if (items.length === 0) return null;
  return (
    <div className="mb-6" data-testid="host-service-announcements">
      <h6 className="border-b pb-1 mb-2 flex items-center">
        What it advertises
        <AboutButton />
      </h6>
      {items.map(a => (
        <Announcement key={a.protocol} a={a} />
      ))}
    </div>
  );
}
