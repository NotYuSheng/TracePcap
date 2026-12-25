import { Badge, badgeVariants } from '@/components/ui/badge';
import { OrgKindBadge } from '@components/common/OrgKindBadge';
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { formatDateTime } from '@/utils/formatters/time';

import { Alert } from '@components/common/Alert';
import { useEffect, useRef, useState } from 'react';
import {
  AdjudicationPanel,
  type AdjudicationVerdict,
} from '@components/common/AdjudicationPanel/AdjudicationPanel';
import {
  AXIS_ORDER,
  AXIS_META,
  detectAxisConflict,
  axisFacts,
  type AxisKey,
} from '@/features/network/classificationAxes';
import type { NodeData, NodeType } from '@/features/network/types';
import { DEVICE_TYPES, deviceTypeLabel } from '@/utils/deviceType';
import {
  orderedServiceRoles,
  serviceRoleDetail,
  serviceRoleIcon,
  serviceRoleLabel,
} from '@/utils/serviceRoles';
import { conversationService } from '@/features/conversation/services/conversationService';
import type { DeviceType, HostIdentityEvidence, OsGuess } from '@/types';
import { Spinner } from '@components/common/Spinner/Spinner';
import { HostOccupancySection } from '@components/common/HostOccupancySection';
import { isPrivateIp } from '@/utils/ipClassification';
import { customPrivateRangeService } from '@/features/cluster/services/customPrivateRangeService';
import type { CustomPrivateRange } from '@/features/cluster/types/customPrivateRange.types';
import { buttonVariants } from '@/components/ui/button';
import { cn } from '@/lib/utils';
import {
  ArrowLeftRightIcon,
  InfoIcon,
  NetworkIcon,
  SmartphoneIcon,
  TriangleAlertIcon,
} from 'lucide-react';
import { Icon } from '@components/common/Icon';

/** Predefined override/evidence label options for the Identity panel (matches NodeDetails). */
const DEVICE_LABELS = DEVICE_TYPES.filter(t => t !== 'UNKNOWN').map(deviceTypeLabel);

/**
 * The observed-service nodeType for the conflict check, derived from confirmed service roles. This is
 * deliberately the *service* signal (what the host served), NOT the identity verdict — the whole
 * point of the conflict banner is to notice when the two disagree (#499).
 */
function nodeTypeFromServiceRoles(roles: string[]): NodeType {
  if (roles.includes('dns')) return 'dns-server';
  if (roles.includes('web')) return 'web-server';
  if (roles.includes('api')) return 'web-server';
  return 'unknown';
}

/** ISO country code → flag emoji (regional indicators). */
function countryFlag(code: string): string {
  return code
    .toUpperCase()
    .split('')
    .map(c => String.fromCodePoint(0x1f1e6 + c.charCodeAt(0) - 65))
    .join('');
}

/** Which geo resolver answered — provenance the user can judge (online ipinfo vs bundled offline DB). */
const GEO_SOURCE_LABEL: Record<string, { label: string; title: string }> = {
  ipinfo: {
    label: 'ipinfo.io',
    title:
      'Resolved online via the ipinfo.io API, which this install has opted in to (cached locally). Includes ASN/org.',
  },
  mmdb: {
    label: 'Offline DB',
    title:
      'Resolved from the bundled DB-IP Lite database, the default (nothing leaves this machine). Accuracy may be lower, especially for cloud IPs.',
  },
};
/**
 * Geolocation block for a host — country/flag, ASN, org, and geo-source provenance. Always rendered
 * so the section never silently vanishes: when there is no data it states *why* — "Private IP" for
 * internal addresses (which are never geolocated), or "No geolocation on record" for a public IP the
 * geo database didn't resolve. Custom private-range overrides feed the private/public decision so the
 * message agrees with how the rest of the app classifies the address.
 */
function GeoBlock({ ev, isPrivate }: { ev: HostIdentityEvidence; isPrivate: boolean }) {
  const hasGeo = !!(ev.countryCode || ev.country || ev.asn || ev.org);
  const src = ev.geoSource ? GEO_SOURCE_LABEL[ev.geoSource] : undefined;

  const heading = (
    <h6 className="border-b pb-1 mb-2">
      <span className="text-muted-foreground font-normal" style={{ fontSize: '0.8rem' }}>
        Geolocation
      </span>
    </h6>
  );

  if (!hasGeo) {
    return (
      <div className="mb-6">
        {heading}
        <p className="text-muted-foreground italic mb-0" style={{ fontSize: '0.78rem' }}>
          {isPrivate
            ? 'Private IP — not geolocated. Internal addresses (RFC 1918) are not registered to any location.'
            : 'No geolocation on record for this address.'}
        </p>
      </div>
    );
  }

  return (
    <div className="mb-6">
      {heading}
      <dl className="grid grid-cols-12 gap-x-6 mb-0" style={{ fontSize: '0.8rem' }}>
        <dt className="col-span-4 text-muted-foreground font-normal">Country</dt>
        <dd className="col-span-8 mb-1">
          {ev.countryCode ? (
            <>
              {countryFlag(ev.countryCode)} {ev.country ?? ev.countryCode} ({ev.countryCode})
            </>
          ) : (
            <span className="text-muted-foreground italic">Unknown</span>
          )}
          {src && (
            <span
              className={cn(badgeVariants({ variant: 'secondary' }), 'ml-2 align-middle')}
              style={{
                backgroundColor: ev.geoSource === 'ipinfo' ? '#198754' : '#6c757d',
                fontSize: '0.65rem',
              }}
              title={src.title}
            >
              {src.label}
            </span>
          )}
        </dd>
        {ev.asn && (
          <>
            <dt className="col-span-4 text-muted-foreground font-normal">ASN</dt>
            <dd className="col-span-8 mb-1 font-mono">{ev.asn}</dd>
          </>
        )}
        {ev.org && (
          <>
            <dt className="col-span-4 text-muted-foreground font-normal">Organisation</dt>
            <dd className="col-span-8 mb-1">
              {ev.org}
              <OrgKindBadge kind={ev.orgKind} id={`host-org-kind-${ev.ip}`} className="ml-2" />
            </dd>
          </>
        )}
      </dl>
      <p className="text-muted-foreground italic mt-1 mb-0" style={{ fontSize: '0.68rem' }}>
        Inferred from a geo database — the address range’s registration, not the device’s true
        location.
      </p>
    </div>
  );
}

/**
 * Adapts the flat evidence DTO into the partial {@link NodeData} shape the axis helpers already read,
 * so `axisFacts` / `detectAxisConflict` stay a single tested implementation rather than being
 * duplicated for a second data source.
 */
function toNodeData(ev: HostIdentityEvidence): NodeData {
  return {
    ip: ev.ip,
    manufacturer: ev.manufacturer ?? undefined,
    ttl: ev.ttl ?? undefined,
    serviceRoles: ev.serviceRoles,
    nodeTypeEvidence: { ndpiApps: ev.ndpiApps },
    initiatedConversations: ev.initiatedConversations,
    answeredConversations: ev.answeredConversations,
    conversationCount: ev.conversationCount,
    peerCount: ev.peerCount,
    nodeType: nodeTypeFromServiceRoles(ev.serviceRoles),
    deviceType: ev.basis === 'HUMAN' ? undefined : (ev.primaryLabel as DeviceType | undefined),
    // Fields the axis helpers never read — filled to satisfy the type.
    packetsSent: 0,
    packetsReceived: 0,
    bytesSent: 0,
    bytesReceived: 0,
    totalBytes: 0,
    role: 'unknown',
    protocols: [],
    connections: 0,
  };
}

interface Props {
  fileId: string;
  ip: string;
  /** Called after an override/evidence change, so a parent (e.g. the graph) can refresh its copy. */
  onChanged?: () => void;
  /**
   * The device being looked at when several devices held this address (#918): its position and
   * key (the bare IP for the first, `ip@<start>` for a later one). A graph node for one device sets
   * them; otherwise the first device is shown and the analyst can pick another.
   */
  occupancyIdx?: number;
  deviceKey?: string;
  /** Called when the analyst picks another device, so the parent's role section follows it. */
  onSelectDevice?: (idx: number, key: string) => void;
  /** Where the panel was opened from: a graph node for one device, or the address. */
  fromGraphNode?: boolean;
}

/** Operating systems an analyst can pick for the host-os override (#1487). */
const OS_LABELS = [
  'Windows',
  'Linux',
  'macOS',
  'iOS',
  'Android',
  'FreeBSD',
  'Network device OS',
  'Embedded / IoT',
];

const osLabel = (g: OsGuess) => (g.flavor ? `${g.name} ${g.flavor}` : g.name);

/**
 * The OS verdict from the guesses: the most confident operating system (a tool's fingerprint isn't
 * one). Each guess is a candidate, with what its packets showed and what it matched.
 */
function osVerdict(guesses: OsGuess[]): AdjudicationVerdict {
  const os = guesses.filter(g => g.osClass !== '!');
  const best = os[0];
  return {
    label: best ? osLabel(best) : 'Unknown',
    basis: 'MACHINE',
    confidence: best?.confidence,
    contested: false,
    candidates: os.map(g => ({
      label: osLabel(g),
      source: `${g.side === 'REQUEST' ? 'its SYNs, as a client' : 'its SYN-ACKs, as a server'} (${g.source === 'tracepcap' ? "TracePcap's signatures" : "p0f's older signatures"}${g.fuzzy ? ', quirks ignored' : ''})`,
      score: g.confidence,
      reasons: [
        `seen ${g.signature ?? '?'}`,
        `matched ${g.matched ?? '?'}`,
        `${g.packets} packet${g.packets === 1 ? '' : 's'}`,
      ],
    })),
  };
}

/**
 * The shared "verdict, and why" host-classification block (#556 follow-up): the adjudicated Identity
 * (with override / evidence tools) plus the three measured evidence axes and the conflict banner.
 *
 * <p>This is the block that used to live only inside NodeDetails. Promoting it here — fed by a
 * fileId+ip evidence fetch — lets the conversation host click, the monitor drift panels, and the
 * graph node all render the same explainable classification, so users see how a verdict was derived
 * and can correct or append to it everywhere, not only in the graph.
 */
export function HostIdentitySection({
  fileId,
  ip,
  onChanged,
  occupancyIdx,
  deviceKey,
  onSelectDevice,
  fromGraphNode,
}: Props) {
  // Which device's identity is shown (#918 slice 3). The identity, override and evidence are keyed by
  // the device, so a label set here is that device's, not the whole address's.
  const [selected, setSelected] = useState<{ idx?: number; key: string }>({
    idx: occupancyIdx,
    key: deviceKey ?? ip,
  });
  const [deviceCount, setDeviceCount] = useState(0);
  useEffect(() => {
    setSelected({ idx: occupancyIdx, key: deviceKey ?? ip });
  }, [ip, occupancyIdx, deviceKey]);
  const identityKey = selected.key;
  const [evidence, setEvidence] = useState<HostIdentityEvidence | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [expandedAxis, setExpandedAxis] = useState<AxisKey | null>(null);
  const [evidenceInfoOpen, setEvidenceInfoOpen] = useState(false);
  // Custom private-range overrides, so the "why no geo" message agrees with how the rest of the app
  // classifies this address (a user can force a public IP internal, or vice versa).
  const [customRanges, setCustomRanges] = useState<CustomPrivateRange[]>([]);
  useEffect(() => {
    let alive = true;
    customPrivateRangeService
      .list()
      .then(r => {
        if (alive) setCustomRanges(r);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, []);

  // Guard against a slow response landing after the section has moved to another host.
  const currentIpRef = useRef(identityKey);
  currentIpRef.current = identityKey;

  const load = () => {
    const key = identityKey;
    setLoading(true);
    setError(null);
    conversationService
      .getHostIdentityEvidence(fileId, key)
      .then(ev => {
        if (key !== currentIpRef.current) return;
        setEvidence(ev);
      })
      .catch(() => {
        if (key !== currentIpRef.current) return;
        setError('Could not load this host’s classification.');
      })
      .finally(() => {
        if (key === currentIpRef.current) setLoading(false);
      });
  };

  useEffect(() => {
    setExpandedAxis(null);
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fileId, identityKey]);

  const handleChanged = () => {
    // Re-fetch our own copy so the verdict reflects the override, then let the parent refresh too.
    load();
    onChanged?.();
  };

  if (loading) {
    return (
      <div className="mb-6 text-muted-foreground text-sm flex items-center gap-2">
        <Spinner size="sm" /> Loading classification…
      </div>
    );
  }
  if (error || !evidence) {
    return (
      <p className="mb-6 text-muted-foreground text-sm italic">
        {error ?? 'No classification available.'}
      </p>
    );
  }

  const nodeData = toNodeData(evidence);

  // More than one device held the address (#918): pick which one the identity below is about.
  const reused = deviceCount > 1 || occupancyIdx != null;
  const focusIdx = selected.idx ?? (reused ? 0 : undefined);
  const isThisNode = fromGraphNode && selected.key === (deviceKey ?? ip);
  const devices = (
    <HostOccupancySection
      fileId={fileId}
      ip={ip}
      focusIdx={focusIdx}
      focusLabel={isThisNode ? 'this node' : 'showing'}
      onSelect={(o, key) => {
        setSelected({ idx: o.idx, key });
        onSelectDevice?.(o.idx, key);
      }}
      onDevices={n => {
        setDeviceCount(n);
        // Merged back into one device: show the address.
        if (n < 2 && selected.key !== ip) {
          setSelected({ key: ip });
          onSelectDevice?.(0, ip);
        }
      }}
    />
  );

  return (
    <>
      {reused && (
        <>
          <Alert variant="info" className="py-2 text-sm mb-2" data-testid="host-one-device">
            <SmartphoneIcon aria-hidden="true" className="mr-1" />
            More than one device used {ip} in this capture, in turn or on networks that share its
            range
            {fromGraphNode ? ', so the graph shows each one as its own node' : ''}. The identity,
            label and evidence below are for the device marked{' '}
            <strong>{isThisNode ? 'this node' : 'showing'}</strong>, classified from its own
            traffic. Use <strong>Show this device</strong> to look at another.
          </Alert>
          {devices}
        </>
      )}

      {/* Adjudicated identity — verdict, override, evidence, "why". */}
      <AdjudicationPanel
        fileId={fileId}
        question="host-identity"
        entityKey={identityKey}
        title="Identity"
        labelOptions={DEVICE_LABELS}
        verdict={{
          label: evidence.primaryLabel ?? 'Unknown',
          basis: evidence.basis,
          confidence: evidence.confidence,
          contested: evidence.contested,
          candidates: evidence.candidates ?? undefined,
        }}
        onChanged={handleChanged}
      />
      {/* What it serves (#499): badges beside the verdict, never a competing answer to "what is it". */}
      {orderedServiceRoles(evidence.serviceRoles).length > 0 && (
        <div className="flex flex-wrap items-center gap-1 text-sm mb-4" data-testid="host-services">
          <span className="text-muted-foreground mr-1">Serves</span>
          {orderedServiceRoles(evidence.serviceRoles).map(role => (
            <Badge key={role} variant="light" className="border font-normal">
              <Icon name={serviceRoleIcon(role)} aria-hidden="true" className="mr-1" />
              {serviceRoleLabel(role)}
              <span className="sr-only">: {serviceRoleDetail(role)}</span>
            </Badge>
          ))}
        </div>
      )}

      {/* Its operating system (#1487): a passive guess from its TCP handshakes, with an override. */}
      <AdjudicationPanel
        fileId={fileId}
        question="host-os"
        entityKey={identityKey}
        title="Operating system"
        labelOptions={OS_LABELS}
        basisNote="Matched from TCP handshake signatures"
        allowEvidence={false}
        verdict={osVerdict(evidence.osGuesses ?? [])}
        onChanged={handleChanged}
      />
      {(evidence.osGuesses ?? []).some(g => g.osClass === '!') && (
        <Alert variant="warning" className="py-2 text-sm mb-4" data-testid="host-os-tool">
          <TriangleAlertIcon aria-hidden="true" className="mr-1" />
          Its handshakes look like a tool, not an operating system:{' '}
          <strong>
            {(evidence.osGuesses ?? [])
              .filter(g => g.osClass === '!')
              .map(osLabel)
              .join(', ')}
          </strong>
          .
        </Alert>
      )}

      {/* What this "host" is (#918): a shared virtual address, or possibly more than one machine. */}
      {evidence.addressKind === 'VIRTUAL_FAILOVER' && (
        <Alert variant="info" className="py-2 text-sm mb-4" data-testid="host-virtual-address">
          <NetworkIcon aria-hidden="true" className="mr-1" />
          This is a router failover pair's shared virtual address, not a machine of its own.
        </Alert>
      )}
      {evidence.reclassified && (
        <Alert variant="info" className="py-2 text-sm mb-4" data-testid="host-reclassified">
          <ArrowLeftRightIcon aria-hidden="true" className="mr-1" />
          Device type changed by Re-apply on {formatDateTime(evidence.reclassified.at)}
          {evidence.reclassified.by && <> ({evidence.reclassified.by})</>}: it was{' '}
          <strong>{deviceTypeLabel(evidence.reclassified.from as DeviceType)}</strong>
          {evidence.reclassified.rules && (
            <>, until rule {evidence.reclassified.rules} changed its vote</>
          )}
          .
        </Alert>
      )}
      {evidence.identityWarning && (
        <Alert variant="warning" className="py-2 text-sm mb-4" data-testid="host-identity-warning">
          <TriangleAlertIcon aria-hidden="true" className="mr-1" />
          {evidence.identityWarning}
          {evidence.ttls && evidence.ttls.length > 1 && (
            <> TTLs seen: {evidence.ttls.join(', ')}.</>
          )}
        </Alert>
      )}

      {/* Which devices held this address, and when (#918 item 3). */}
      {!reused && devices}

      {/* Evidence weighed — the independent measured signals behind the verdict. */}
      <div className="mb-6">
        <h6 className="border-b pb-1 mb-2 flex items-center">
          <span className="text-muted-foreground font-normal" style={{ fontSize: '0.8rem' }}>
            Evidence weighed
          </span>
          <button
            type="button"
            aria-label="How Identity and this evidence relate"
            className={cn(buttonVariants({ variant: 'link' }), 'p-0 ml-1 text-muted-foreground')}
            style={{ fontSize: '0.8rem', lineHeight: 1 }}
            onClick={e => {
              e.stopPropagation();
              setEvidenceInfoOpen(true);
            }}
          >
            <InfoIcon aria-hidden="true" />
          </button>
        </h6>
        {AXIS_ORDER.map(key => {
          const meta = AXIS_META[key];
          const facts = axisFacts(nodeData, key);
          const expanded = expandedAxis === key;
          return (
            <div key={key} className="mb-1">
              <div
                role="button"
                tabIndex={0}
                aria-expanded={expanded}
                title={`Inspect ${meta.label} — ${meta.caption}`}
                className="flex items-start gap-2"
                style={{ fontSize: '0.8rem', cursor: 'pointer' }}
                onClick={e => {
                  e.stopPropagation();
                  setExpandedAxis(expanded ? null : key);
                }}
                onKeyDown={e => {
                  if (e.key === 'Enter' || e.key === ' ') {
                    e.preventDefault();
                    e.stopPropagation();
                    setExpandedAxis(expanded ? null : key);
                  }
                }}
              >
                <span className="text-muted-foreground" style={{ minWidth: '100px' }}>
                  {meta.label}
                </span>
                {facts.length > 0 ? (
                  // Plain spans in a flex column, not a <ul>: this sits inside a role="button"
                  // element, where list semantics are an invalid content model and confuse the
                  // button's accessible-name computation. One fact per line, no list role.
                  <span className="grow flex flex-col">
                    {facts.map((fact, i) => (
                      <span key={i}>{fact}</span>
                    ))}
                  </span>
                ) : (
                  <span className="text-muted-foreground italic grow">Nothing observed</span>
                )}
                <Icon
                  name={expanded ? 'bi-chevron-up' : 'bi-chevron-down'}
                  aria-hidden="true"
                  className="text-muted-foreground"
                />
              </div>
              {expanded && (
                <div
                  className="mt-2 ml-2 pl-2 border-l text-muted-foreground"
                  style={{ fontSize: '0.72rem' }}
                >
                  {meta.derivation}
                </div>
              )}
            </div>
          );
        })}
        {(() => {
          const humanVerdict = evidence.basis === 'HUMAN';
          const { conflict, detail } = detectAxisConflict(
            humanVerdict ? { ...nodeData, deviceType: undefined } : nodeData
          );
          return conflict ? (
            <div
              className="flex items-start gap-1 mt-2 text-amber-700 dark:text-amber-300"
              style={{ fontSize: '0.72rem' }}
            >
              <TriangleAlertIcon aria-hidden="true" className="mt-1" />
              <span>
                <strong>Evidence conflicts.</strong> {detail} Worth a look — if the service evidence
                is right, correct Identity with <em>“I disagree”</em>.
              </span>
            </div>
          ) : null;
        })()}
      </div>

      {/* Geolocation — external-host country/ASN/org, restored from the old conversation modal. */}
      <GeoBlock ev={evidence} isPrivate={isPrivateIp(ip, customRanges)} />

      {/* Explainer modal — how Identity and the evidence axes relate (#499). */}
      <Dialog
        open={evidenceInfoOpen}
        onOpenChange={open => {
          if (!open) setEvidenceInfoOpen(false);
        }}
      >
        <DialogContent aria-describedby={undefined}>
          <DialogHeader>
            <DialogTitle style={{ fontSize: '1rem' }}>How this host is classified</DialogTitle>
          </DialogHeader>
          <div style={{ fontSize: '0.85rem' }}>
            <p>
              <strong>Identity</strong> is the one answer to “what is this host?” — the adjudicated
              verdict. Its confidence and the per-candidate score breakdown live in the Identity
              panel’s “Why”.
            </p>
            <p className="mb-0">
              The <strong>evidence axes</strong> in this panel are the independent measured facts
              the verdict weighed — <em>Hardware</em> (physical fingerprint),{' '}
              <em>Ports / Service</em> (what it did on the wire), and <em>Behaviour</em> (who opened
              the connections). They carry facts only; the scores belong to Identity. Disagree with
              the verdict? Use “I disagree” to set it, or add evidence to feed the vote.
            </p>
          </div>
        </DialogContent>
      </Dialog>
    </>
  );
}
