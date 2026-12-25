import type { ComponentType } from 'react';
import {
  CloudIcon,
  GraduationCapIcon,
  LandmarkIcon,
  ServerIcon,
  ShieldIcon,
  WifiIcon,
} from 'lucide-react';
import { Badge, type BadgeVariant } from '@/components/ui/badge';
import { InfoHint } from '@components/common/InfoHint';
import { cn } from '@/lib/utils';

/** What kind of org owns an address, as the backend's `OrgKind` reads it from the org's name. */
export type OrgKind = 'VPN' | 'CDN' | 'HOSTING' | 'ISP' | 'EDUCATION' | 'GOVERNMENT';

const KINDS: Record<
  OrgKind,
  {
    label: string;
    variant: BadgeVariant;
    icon: ComponentType<{ className?: string }>;
    note: string;
  }
> = {
  VPN: {
    label: 'VPN',
    variant: 'warning',
    icon: ShieldIcon,
    note: 'A VPN or proxy provider: the person behind this address is somewhere else.',
  },
  CDN: {
    label: 'Cloud / CDN',
    variant: 'light',
    icon: CloudIcon,
    note: 'A big cloud, CDN or content provider: usually an ordinary service.',
  },
  HOSTING: {
    label: 'Hosting',
    variant: 'info',
    icon: ServerIcon,
    note: 'Rented servers (VPS, datacentre). Anyone can rent one, so they often host C2 and exfiltration endpoints.',
  },
  ISP: {
    label: 'ISP',
    variant: 'light',
    icon: WifiIcon,
    note: 'A telco or ISP: often a home or mobile connection.',
  },
  EDUCATION: {
    label: 'Education',
    variant: 'light',
    icon: GraduationCapIcon,
    note: 'A university or school network.',
  },
  GOVERNMENT: {
    label: 'Government',
    variant: 'light',
    icon: LandmarkIcon,
    note: 'A government network.',
  },
};

/**
 * A small badge for the kind of org that owns an address (#295), with an ⓘ saying how it was
 * read. Renders nothing when the kind is unknown.
 */
export function OrgKindBadge({
  kind,
  id,
  className,
}: {
  kind?: string | null;
  /** Unique per page, for the ⓘ popover. */
  id: string;
  className?: string;
}) {
  const info = kind ? KINDS[kind as OrgKind] : undefined;
  if (!info) return null;
  const Icon = info.icon;
  return (
    <span className={cn('inline-flex items-center align-middle', className)}>
      <Badge variant={info.variant} className="gap-1" data-testid="org-kind">
        <Icon className="size-3" aria-hidden />
        {info.label}
      </Badge>
      <InfoHint
        id={id}
        title={info.label}
        label="About the organisation type"
        kind="How it works"
        source="the organisation's name in the GeoIP database"
        docs="features/conversations"
      >
        <p className="mb-2">{info.note}</p>
        <p className="mb-0 text-muted-foreground">
          Read from the owning organisation's name against lists of known providers, offline. An
          organisation it doesn't recognise gets no badge, so no badge doesn't mean an ordinary
          business.
        </p>
      </InfoHint>
    </span>
  );
}
