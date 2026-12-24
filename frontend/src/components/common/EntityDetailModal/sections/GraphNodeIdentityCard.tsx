import { useEffect, useState, type ReactNode } from 'react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { PermissionLock } from '@components/common/PermissionLock';
import { usePermission } from '@/features/me/useMe';
import type { GraphNode } from '@/features/network/types';
import type { DeviceType } from '@/types';
import {
  deviceTypeColor,
  deviceTypeIcon,
  deviceTypeLabel,
  nodeIdentityKey,
} from '@/utils/deviceType';
import {
  orderedServiceRoles,
  serviceRoleDetail,
  serviceRoleIcon,
  serviceRoleLabel,
} from '@/utils/serviceRoles';
import { adjudicationService } from '@/features/insights/services/adjudicationService';
import { HostnameSourceBadge } from '@components/common/HostnameSourceBadge/HostnameSourceBadge';
import { LoggedInUserSourceBadge } from '@components/common/LoggedInUserSourceBadge/LoggedInUserSourceBadge';
import { MessageCircleMoreIcon, X } from 'lucide-react';
import { Icon } from '@components/common/Icon';

interface Props {
  node: GraphNode;
  fileId: string;
  /** The identity key (the bare IP, or `ip@<start>` for a later device on a reused address). */
  identityKey: string;
  /** The heading's id, which labels the dialog. */
  titleId: string;
  /** Extra badges from the caller (monitor status, compare markers). */
  badges?: ReactNode;
  /** The role section, rendered under the facts. */
  role?: ReactNode;
  onShowEvidence: () => void;
  onShowConversations: () => void;
  /** More actions under "Show its conversations". */
  extraActions?: ReactNode;
  /** On narrow screens the card stacks on top, so it carries the dialog's close button. */
  onClose: () => void;
}

/**
 * The left half of the node dialog: what the host is, the facts that say so, a one-click confirm
 * when the verdict is a machine guess, and what to do next.
 */
export function GraphNodeIdentityCard({
  node,
  fileId,
  identityKey,
  titleId,
  badges,
  role,
  onShowEvidence,
  onShowConversations,
  onClose,
  extraActions,
}: Props) {
  const d = node.data;
  const [confirmed, setConfirmed] = useState<string | null>(
    d.identityBasis === 'HUMAN' ? (d.identityLabel ?? null) : null
  );
  const [busy, setBusy] = useState(false);
  const canOverride = usePermission('OVERRIDE_ANSWERS');
  const [error, setError] = useState(false);
  useEffect(() => {
    setConfirmed(d.identityBasis === 'HUMAN' ? (d.identityLabel ?? null) : null);
    setError(false);
  }, [node.id, d.identityBasis, d.identityLabel]);

  const kind = (confirmed ?? nodeIdentityKey(d)) as DeviceType;
  const candidates = (d.identityCandidates ?? [])
    .slice()
    .sort((a, b) => b.score - a.score)
    .slice(0, 3);
  const isL2 = !!d.isL2;

  const confirm = async (label: string) => {
    setBusy(true);
    setError(false);
    try {
      await adjudicationService.setOverride(
        fileId,
        'host-identity',
        identityKey,
        label,
        'Confirmed from the node dialog'
      );
      setConfirmed(label);
    } catch {
      setError(true);
    } finally {
      setBusy(false);
    }
  };

  const state = confirmed
    ? 'confirmed'
    : d.identityContested
      ? 'the signals disagree'
      : 'not confirmed';

  return (
    <aside className="node-card" aria-label="What this host is">
      <div className="node-card-head flex items-center gap-3">
        {/* The identity's own colour, as its node on the graph and its legend entry (#499). */}
        <div
          className="node-card-icon w-12 h-12 flex-none rounded-[12px] bg-[#dbeafe] text-[#1d4ed8] flex items-center justify-center text-[24px] dark:bg-[rgba(59,_130,_246,_0.2)] dark:text-[#93c5fd]"
          aria-hidden="true"
          style={{
            color: deviceTypeColor(kind),
            background: `color-mix(in srgb, ${deviceTypeColor(kind)} 14%, transparent)`,
          }}
        >
          <Icon name={deviceTypeIcon(kind)} aria-hidden="true" />
        </div>
        <div className="min-w-0">
          <h2 id={titleId} className="node-card-title m-0 text-[20px] font-bold wrap-anywhere">
            {d.hostname || (isL2 ? (d.mac ?? d.ip) : d.ip)}
          </h2>
          <div className="node-card-kind text-(--tp-text-muted)">
            {kind === 'UNKNOWN' ? 'Unknown type' : deviceTypeLabel(kind)} ·{' '}
            <span className={confirmed ? 'node-card-confirmed' : 'node-card-unconfirmed'}>
              {state}
            </span>
          </div>
          {orderedServiceRoles(d.serviceRoles).length > 0 && (
            // What it serves: badges, as on the node's rim; never a second answer to what it is.
            <div
              className="flex flex-wrap items-center gap-1 mt-1 text-sm"
              data-testid="node-card-services"
            >
              <span className="text-muted-foreground">Serves</span>
              {orderedServiceRoles(d.serviceRoles).map(role => (
                <Badge key={role} variant="light" className="border font-normal">
                  <Icon name={serviceRoleIcon(role)} aria-hidden="true" className="mr-1" />
                  {serviceRoleLabel(role)}
                  <span className="sr-only">: {serviceRoleDetail(role)}</span>
                </Badge>
              ))}
            </div>
          )}
          {badges && <div className="flex flex-wrap gap-1 mt-1">{badges}</div>}
        </div>
        <button
          type="button"
          className="inline-flex size-8 shrink-0 items-center justify-center rounded-md text-muted-foreground hover:bg-accent hover:text-foreground ml-auto self-start lg:hidden"
          aria-label="Close (Esc)"
          onClick={onClose}
        >
          <X className="size-4" aria-hidden="true" />
        </button>
      </div>

      <dl className="node-card-facts">
        {!isL2 && (
          <>
            <dt>Address</dt>
            <dd className="font-mono">{d.ip}</dd>
          </>
        )}
        {d.mac && (
          <>
            <dt>MAC</dt>
            <dd className="font-mono">{d.mac}</dd>
          </>
        )}
        {d.manufacturer && (
          <>
            <dt>Maker</dt>
            <dd>{d.manufacturer}</dd>
          </>
        )}
        {d.hostname && d.hostnameSource && (
          <>
            <dt>Name from</dt>
            <dd>
              <HostnameSourceBadge source={d.hostnameSource} />
            </dd>
          </>
        )}
        {(d.loggedInUserCount ?? 0) > 1 ? (
          <>
            <dt>Accounts</dt>
            <dd>{d.loggedInUserCount} Windows accounts, see Traffic</dd>
          </>
        ) : (
          d.loggedInUser && (
            <>
              {/* "Looked up" for LDAP-only evidence: a lookup isn't proof of a sign-in (#812). */}
              <dt>{d.loggedInUserSource === 'ldap_dn' ? 'Looked up' : 'Signed in'}</dt>
              <dd className="flex items-center gap-1 flex-wrap">
                <span>
                  {d.loggedInUser}
                  {d.loggedInUserRealName && (
                    <span className="text-muted-foreground" data-testid="logged-in-user-real-name">
                      {' '}
                      ({d.loggedInUserRealName})
                    </span>
                  )}
                </span>
                <LoggedInUserSourceBadge source={d.loggedInUserSource} />
              </dd>
            </>
          )
        )}
        {d.ttl != null && (
          <>
            <dt>TTL</dt>
            <dd>{d.ttl}</dd>
          </>
        )}
      </dl>

      {!isL2 && !confirmed && (
        <div
          className="node-card-confirm p-3 border border-[#fde68a] rounded-[10px] bg-(--tp-surface) flex flex-col gap-2 dark:border-[rgba(252,_211,_77,_0.4)]"
          data-testid="node-confirm"
        >
          <strong>Confirm what it is</strong>
          <span className="text-muted-foreground">
            {candidates.length > 0
              ? candidates
                  .map(c => `${deviceTypeLabel(c.label as DeviceType)} ${Math.round(c.score)}`)
                  .join(' · ')
              : 'TracePcap has no strong guess yet.'}
            {d.identityContested ? '. The signals disagree.' : ''}
          </span>
          <div className="flex flex-wrap gap-1">
            {candidates.map(c => (
              <Button
                variant="outline"
                key={c.label}
                size="sm"
                disabled={busy || !canOverride.allowed}
                onClick={() => confirm(c.label)}
              >
                {deviceTypeLabel(c.label as DeviceType)}
              </Button>
            ))}
            <Button variant="outline" size="sm" onClick={onShowEvidence}>
              {candidates.length > 0 ? 'Other…' : 'See the evidence'}
            </Button>
            {candidates.length > 0 && (
              <PermissionLock action="OVERRIDE_ANSWERS" className="self-center" />
            )}
          </div>
          {error && (
            <span className="text-destructive">Couldn’t save that. Try again from Identity.</span>
          )}
        </div>
      )}

      {role}

      <div className="node-card-actions mt-auto flex flex-col gap-2">
        {!isL2 && (
          <Button onClick={onShowConversations}>
            <MessageCircleMoreIcon aria-hidden="true" className="mr-2" />
            Show its conversations
          </Button>
        )}
        {extraActions}
      </div>
    </aside>
  );
}
