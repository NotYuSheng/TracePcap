import { useEffect, useState, type ReactNode } from 'react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { InfoPopover } from '@components/common/InfoPopover';
import { EscapableOverlayTrigger } from '@components/common/EscapableOverlayTrigger';
import { conversationService } from '@/features/conversation/services/conversationService';
import type { LinkAnnouncement } from '@/features/conversation/types';
import { formatDateTime } from '@/utils/formatters/time';
import { plural } from '@/utils/formatters';
import { InfoIcon } from 'lucide-react';

interface Props {
  fileId: string;
  ip: string;
}

const CAPABILITY_LABEL: Record<string, string> = {
  router: 'Router',
  bridge: 'Switch',
  'access-point': 'Wi-Fi access point',
  phone: 'Phone',
  repeater: 'Repeater',
  'cable-modem': 'Cable modem',
  'station-only': 'End host',
};

function AboutButton() {
  const popover = (
    <InfoPopover
      id="info-link-announcements"
      kind="How it works"
      title="LLDP and CDP"
      source="the device, unchecked"
      docs="features/link-announcements"
    >
      <p className="mb-2">
        Switches, access points and phones announce themselves on their own link every 30 to 60
        seconds: the name they were configured with, their model and software, the port they send
        from and what they are.
      </p>
      <p className="mb-0">
        The device says this about itself and nothing checks it. Its name becomes the host&apos;s
        name, and what it says it is votes for its type; change either from this host&apos;s
        identity above.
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
        aria-label="About LLDP and CDP"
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

function Announcement({ a }: { a: LinkAnnouncement }) {
  const model = a.platform ?? null;
  const port = [a.portId, a.portDescription].filter(Boolean).join(' · ');
  return (
    <div className="mb-4" data-testid="link-announcement">
      <div className="flex items-center gap-2 mb-1">
        <Badge variant="secondary">{a.protocol}</Badge>
        <strong className="break-words">{a.systemName ?? a.mac}</strong>
      </div>
      <dl className="grid grid-cols-12 gap-x-6 text-sm mb-0">
        {model && <Row label="Model">{model}</Row>}
        {a.software && <Row label="Software">{a.software}</Row>}
        {a.description && <Row label="Description">{a.description}</Row>}
        {a.capabilities.length > 0 && (
          <Row label="Says it is">
            {a.capabilities.map(c => (
              <Badge key={c} variant="light" className="border mr-1 font-normal">
                {CAPABILITY_LABEL[c] ?? c}
              </Badge>
            ))}
          </Row>
        )}
        {port && <Row label="Port">{port}</Row>}
        {a.stpRoot && <Row label="Spanning-tree root">{a.stpRoot}</Row>}
        {a.nativeVlan != null && (
          <Row label={a.protocol === 'STP' ? 'VLAN' : 'Native VLAN'}>{a.nativeVlan}</Row>
        )}
        {a.managementAddresses.length > 0 && (
          <Row label="Managed at">{a.managementAddresses.join(', ')}</Row>
        )}
        <Row label="Sent from">{a.mac}</Row>
        <Row label="Seen">
          {plural(a.seenCount, 'time')}
          {a.firstSeen && a.lastSeen && (
            <>
              , {formatDateTime(a.firstSeen)} to {formatDateTime(a.lastSeen)}
            </>
          )}
        </Row>
      </dl>
      {a.matchedBy === 'mac' && (
        <p className="text-sm text-muted-foreground mb-0">
          It gave no management address, so it was matched to this host by the MAC it sent from. A
          switch can send from a port&apos;s MAC rather than its own, so check the match.
        </p>
      )}
    </div>
  );
}

/**
 * What a network device on this host announced about itself over LLDP or CDP (#1459). Shows
 * nothing for a host that announced nothing, which is almost every host.
 */
export function LinkAnnouncementSection({ fileId, ip }: Props) {
  // Keyed by the host it was read for, so a stale read (another ip) never shows.
  const [read, setRead] = useState<{ ip: string; items: LinkAnnouncement[] } | null>(null);

  useEffect(() => {
    let alive = true;
    conversationService
      .getLinkAnnouncements(fileId, ip)
      .then(items => {
        if (alive) setRead({ ip, items });
      })
      .catch(() => {
        if (alive) setRead({ ip, items: [] });
      });
    return () => {
      alive = false;
    };
  }, [fileId, ip]);

  const items = read?.ip === ip ? read.items : [];
  if (items.length === 0) return null;
  return (
    <div className="mb-6" data-testid="host-link-announcements">
      <h6 className="border-b pb-1 mb-2 flex items-center">
        What it announced
        <AboutButton />
      </h6>
      {items.map((a, i) => (
        <Announcement key={`${a.protocol}-${a.mac}-${i}`} a={a} />
      ))}
    </div>
  );
}
