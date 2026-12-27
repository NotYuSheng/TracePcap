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
import { ORG_KINDS, type OrgKind } from '@utils/orgKind';

/** How each kind looks; its words come from `utils/orgKind`. */
const LOOK: Record<
  OrgKind,
  { variant: BadgeVariant; icon: ComponentType<{ className?: string }> }
> = {
  VPN: { variant: 'warning', icon: ShieldIcon },
  CDN: { variant: 'light', icon: CloudIcon },
  HOSTING: { variant: 'info', icon: ServerIcon },
  ISP: { variant: 'light', icon: WifiIcon },
  EDUCATION: { variant: 'light', icon: GraduationCapIcon },
  GOVERNMENT: { variant: 'light', icon: LandmarkIcon },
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
  const words = kind ? ORG_KINDS[kind as OrgKind] : undefined;
  if (!words) return null;
  const { variant, icon: Icon } = LOOK[kind as OrgKind];
  return (
    <span className={cn('inline-flex items-center align-middle', className)}>
      <Badge variant={variant} className="gap-1" data-testid="org-kind">
        <Icon className="size-3" aria-hidden />
        {words.label}
      </Badge>
      <InfoHint
        id={id}
        title={words.label}
        label="About the organisation type"
        kind="How it works"
        source="the organisation's name in the GeoIP database"
        docs="features/conversations"
      >
        <p className="mb-2">{words.note}</p>
        <p className="mb-0 text-muted-foreground">
          Read from the owning organisation's name against lists of known providers, offline. An
          organisation it doesn't recognise gets no badge, so no badge doesn't mean an ordinary
          business.
        </p>
      </InfoHint>
    </span>
  );
}
