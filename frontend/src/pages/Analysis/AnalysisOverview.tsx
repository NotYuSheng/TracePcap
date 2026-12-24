import { TlsHygieneCard } from '@/features/tlsHygiene/TlsHygieneCard';
import { formatClock } from '@/utils/formatters/time';

import { useNetworkContext } from '@/features/detectionRules/useNetworkContext';
import { RuleScopeTag } from '@/features/detectionRules/RuleScopeTag';
import { SuricataRulesetNote } from '@components/common/SuricataRulesetNote';
import { RuleSyncBanner } from '@/features/detectionRules/RuleSyncBanner';
import { NetworkSegmentsPanel } from '@/features/networkSegments/NetworkSegmentsPanel';
import { usePermission } from '@/features/me/useMe';
import { useState, useEffect } from 'react';
import { useOutletContext, useNavigate } from 'react-router-dom';
import type { AnalysisData, TimelineDataPoint } from '@/types';
import { useHostGroups, groupSize } from '@/features/network/hooks/useHostGroups';
import { SourceTag } from '@components/common/SourceTag';
import { WorthALookCard } from '@components/analysis/Overview/WorthALookCard';
import { AttackOverviewCard } from '@components/attack/AttackOverviewCard';
import { MixBar, type MixRow } from '@components/analysis/Overview/MixBar';
import '@components/analysis/Overview/Overview.css';
import { getProtocolColor } from '@/features/network/constants';
import { timelineService } from '@/features/timeline/services/timelineService';
import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';
import { formatBytes, formatDuration } from '@/utils/formatters';
import { clusterApi, type ClusterGraphResponse } from '@/features/cluster/services/clusterApi';
import { TrafficWhereCard } from '@components/analysis/Overview/TrafficWhereCard';
import { FlowsCard } from '@components/analysis/Overview/FlowsCard';
import {
  getAppColor,
  getCategoryColor,
  getL7ProtocolColor,
  getTextColor,
  getSeverityColor,
  RISK_BADGE,
} from '@/utils/appColors';
import { conversationService } from '@/features/conversation/services/conversationService';
import { storyService } from '@/features/story/services/storyService';
import { getExtractedFiles } from '@features/extractedFiles/services/extractedFilesService';
import { EntityDetailModal } from '@components/common/EntityDetailModal';
import { ConfirmedFindingsPanel } from '@components/story/ConfirmedFindingsPanel/ConfirmedFindingsPanel';
import { CaptureQualityNote } from '@components/common/CaptureQualityNote/CaptureQualityNote';
import type { Answer, CategoryStatus, Considered } from '@/types';
import { buttonVariants } from '@/components/ui/button';
import { badgeVariants } from '@/components/ui/badge';
import { cn } from '@/lib/utils';

/** "Where the hosts are" lists this many groups per heading before "Show all". */
const HOSTS_SHOWN = 6;

interface AnalysisOutletContext {
  data: AnalysisData;
  fileId: string;
  refreshSummary?: () => void;
}

const ndpiPopoverBody = (
  <>
    <p className="mb-2">
      Application labels are identified by{' '}
      <a href="/reference/protocols" target="_blank" rel="noopener noreferrer">
        nDPI
      </a>{' '}
      deep packet inspection, which recognises services such as YouTube, WhatsApp, and Zoom by
      traffic signatures and metadata.
    </p>
    <p className="mb-2">
      Encrypted flows (TLS/QUIC) are identified by metadata such as SNI and JA3 fingerprints, not
      payload content.
    </p>
    <p className="mb-2">
      Treat labels as strong indicators, not definitive classifications. Cross-reference the
      destination IP/port and packet payload if a label looks unexpected.
    </p>
    <a href="/reference/protocols" target="_blank" rel="noopener noreferrer" className="text-sm">
      View protocol reference →
    </a>
  </>
);

const l7PopoverBody = (
  <>
    <p className="mb-2">
      Determined by{' '}
      <a href="https://www.wireshark.org/" target="_blank" rel="noopener noreferrer">
        Wireshark
      </a>
      's tshark, which inspects each flow's payload using built-in deterministic dissectors and
      reports the deepest protocol it can decode — e.g. TLS, HTTP, DNS, QUIC.
    </p>
    <p className="mb-0">
      Click any badge to filter the Conversations tab to flows using that protocol.
    </p>
  </>
);

export const AnalysisOverview = () => {
  const { data, fileId } = useOutletContext<AnalysisOutletContext>();
  // Viewed in a network (#925 phase 3): its own rules' matches count as triggered too.
  const [networkContext] = useNetworkContext();
  const [networkTriggered, setNetworkTriggered] = useState<string[]>([]);
  const ctxQuery = networkContext ? `&networkId=${encodeURIComponent(networkContext)}` : '';
  const rulesPermission = usePermission('DETECTION_RULES_GLOBAL');
  const navigate = useNavigate();
  const [signatureSeverities, setSignatureSeverities] = useState<Record<string, string>>({});
  const [signatureScopes, setSignatureScopes] = useState<Record<string, string>>({});
  const [riskTypes, setRiskTypes] = useState<string[]>([]);
  const [extractedFilesCount, setExtractedFilesCount] = useState<number | undefined>(undefined);
  const [answers, setAnswers] = useState<Answer[]>([]);
  const [considered, setConsidered] = useState<Considered[]>([]);
  // Every category's status: null until the investigation is in (or if it failed), so nothing is
  // called open before it has been looked at.
  const [categories, setCategories] = useState<CategoryStatus[] | null>(null);
  const [activity, setActivity] = useState<TimelineDataPoint[]>([]);
  const [activityLoaded, setActivityLoaded] = useState(false);
  const { tops: hostTops } = useHostGroups(fileId, data);
  const [flagged, setFlagged] = useState({ total: 0, risks: 0, suricata: 0, custom: 0 });
  // Hosts by organisation, shared by "Where the traffic goes" and the flows between them.
  const [byOrg, setByOrg] = useState<ClusterGraphResponse | null>(null);
  // "Where the hosts are" groups opened past their first few.
  const [hostsOpen, setHostsOpen] = useState<Set<string>>(new Set());

  useEffect(() => {
    let alive = true;
    clusterApi
      .getClusters(fileId, 'asn', {}, networkContext ?? undefined)
      .then(r => alive && setByOrg(r))
      .catch(
        () => alive && setByOrg({ groupType: 'asn', clusters: [], edges: [], hiddenClusters: 0 })
      );
    return () => {
      alive = false;
    };
  }, [fileId, networkContext]);

  // Packets over time for the activity chart, and how the flagged conversations were flagged.
  useEffect(() => {
    let alive = true;
    timelineService
      .getTimelineData(fileId, undefined, 60)
      .then(points => {
        if (alive) setActivity(points);
      })
      .finally(() => {
        if (alive) setActivityLoaded(true);
      })
      .catch(() => {});
    apiClient
      .get<{ flowRisks?: string[]; suricataAlerts?: unknown[]; customSignatures?: string[] }[]>(
        API_ENDPOINTS.SECURITY_ALERTS(fileId)
      )
      .then(r => {
        if (!alive) return;
        const rows = r.data ?? [];
        setFlagged({
          total: rows.length,
          risks: rows.filter(x => (x.flowRisks?.length ?? 0) > 0).length,
          suricata: rows.filter(x => (x.suricataAlerts?.length ?? 0) > 0).length,
          custom: rows.filter(x => (x.customSignatures?.length ?? 0) > 0).length,
        });
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [fileId]);
  const [unknowns, setUnknowns] = useState<string[]>([]);

  // Entity detail modal
  type EntityModalState = { type: 'PROTOCOL' | 'APPLICATION'; key: string; name: string } | null;
  const [entityModal, setEntityModal] = useState<EntityModalState>(null);

  useEffect(() => {
    conversationService
      .getSignatureRules(fileId, networkContext)
      .then(rules => {
        const map: Record<string, string> = {};
        const scopes: Record<string, string> = {};
        rules.forEach(r => {
          map[r.name] = r.severity;
          scopes[r.name] = r.scope;
        });
        setSignatureSeverities(map);
        setSignatureScopes(scopes);
      })
      .catch(console.error);

    conversationService.getRiskTypes(fileId).then(setRiskTypes).catch(console.error);

    getExtractedFiles(fileId)
      .then(files => setExtractedFilesCount(files.length))
      .catch(() => setExtractedFilesCount(undefined));

    storyService
      .getInvestigation(fileId)
      .then(s => {
        setAnswers(s.answers);
        setUnknowns(s.unknowns);
        setConsidered(s.considered);
        setCategories(s.categories);
      })
      .catch(() => {
        setAnswers([]);
        setUnknowns([]);
        setConsidered([]);
        setCategories(null);
      });
    if (networkContext) {
      conversationService
        .getCustomSignatures(fileId, networkContext)
        .then(setNetworkTriggered)
        .catch(() => setNetworkTriggered([]));
    }
  }, [fileId, networkContext]);

  // In a network, the network-aware list: stored matches minus the global rules it switched off,
  // plus its own rules' matches (#925 phases 3-4).
  const triggeredRules = networkContext ? networkTriggered : (data.triggeredCustomRules ?? []);

  const detectedApps = data.detectedApplications ?? [];

  // "26m 12s" for a short capture; days, months or years past two days, not "8846328m 29s".
  const durationText = formatDuration(data.timeRange ? data.timeRange[1] - data.timeRange[0] : 0);
  const protoRows: MixRow[] = (data.protocolDistribution ?? []).map(p => ({
    name: p.protocol,
    packets: p.count,
    bytes: p.bytes,
    percentage: p.percentage,
    color: getProtocolColor(p.protocol),
  }));
  const catRows: MixRow[] = (data.categoryDistribution ?? []).map(c => ({
    name: c.category,
    packets: c.count,
    bytes: c.bytes,
    percentage: c.percentage,
    color: getCategoryColor(c.category),
  }));
  const maxBin = Math.max(1, ...activity.map(a => a.packetCount));
  const topConvs = (data.topConversations ?? []).slice(0, 5);
  // The summary sends srcIp/dstIp here, not the endpoints pair the type declares.
  const ends = (c: (typeof topConvs)[number]) => {
    const raw = c as unknown as { srcIp?: string; dstIp?: string };
    const a = c.endpoints?.[0]?.ip ?? raw.srcIp ?? '?';
    const b = c.endpoints?.[1]?.ip ?? raw.dstIp ?? '?';
    return `${a} ↔ ${b}`;
  };
  const maxConv = Math.max(1, ...topConvs.map(c => c.totalBytes));

  return (
    <div className="analysis-overview">
      {/* Out of date with the detection rules? Says which, and offers Re-apply (#925 phase 2). */}
      <RuleSyncBanner
        fileId={fileId}
        canReapply={rulesPermission.allowed}
        reason={rulesPermission.reason}
      />

      <div className="ov-grid">
        {/* Left: the traffic. */}
        <div className="ov-col">
          <section className="ov-card ov-totals" aria-label="Totals">
            <div>
              <b>
                {Array.isArray(data.uniqueHosts)
                  ? data.uniqueHosts.length.toLocaleString()
                  : (data.uniqueHosts ?? '—')}
              </b>
              <span>hosts</span>
            </div>
            <div>
              <b>{data.totalConversations.toLocaleString()}</b>
              <span>conversations</span>
            </div>
            <div>
              <b>{data.totalPackets.toLocaleString()}</b>
              <span>packets</span>
            </div>
            <div>
              <b>{durationText}</b>
              <span>captured</span>
            </div>
          </section>

          {
            <section className="ov-card" aria-labelledby="ov-activity">
              {activity.length > 1 ? (
                <>
                  <div className="ov-head">
                    <h2 id="ov-activity">Activity over time</h2>
                    <SourceTag id="src-activity" source="tshark" title="How activity is worked out">
                      <p className="mb-0">
                        Every packet's timestamp, as tshark read it from the capture, counted into
                        equal time slices. Each bar is the packets in one slice; hover it for the
                        count.
                      </p>
                    </SourceTag>
                  </div>
                  <div
                    className="ov-activity"
                    role="img"
                    aria-label={`Packets over time, peak ${maxBin} in one slice`}
                  >
                    {activity.map(a => (
                      <span
                        key={a.timestamp}
                        style={{ height: `${Math.max(4, (a.packetCount / maxBin) * 100)}%` }}
                        title={`${formatClock(a.timestamp)}: ${a.packetCount} packets`}
                      />
                    ))}
                  </div>
                  <div className="ov-activity-axis">
                    <span>{formatClock(activity[0].timestamp)}</span>
                    <span>{formatClock(activity[activity.length - 1].timestamp)}</span>
                  </div>
                </>
              ) : (
                <p className="text-sm text-muted-foreground mb-0">
                  {activityLoaded ? 'This capture is too short to chart over time.' : 'Loading…'}
                </p>
              )}
            </section>
          }

          <TrafficWhereCard fileId={fileId} networkId={networkContext ?? undefined} byOrg={byOrg} />
          <FlowsCard byOrg={byOrg} />

          {(protoRows.length > 0 || catRows.length > 0) && (
            <section className="ov-card" aria-labelledby="ov-mix">
              <div className="ov-head">
                <h2 id="ov-mix">Traffic mix</h2>
                <SourceTag
                  id="src-mix"
                  source="tshark and nDPI"
                  title="How the traffic mix is worked out"
                >
                  <p className="mb-2">
                    <strong>Protocols</strong>: tshark dissects every packet and reports the
                    highest-layer protocol it recognises. Shares are of packets.
                  </p>
                  <p className="mb-0">
                    <strong>Categories</strong>: nDPI puts each conversation's application into a
                    category (Web, Media, System…), and its packets count towards it.
                  </p>
                </SourceTag>
              </div>
              {protoRows.length > 0 && (
                <MixBar title="Protocols" column="Protocol" rows={protoRows} limit={10} />
              )}
              {catRows.length > 0 && (
                <MixBar title="Categories" column="Category" rows={catRows} limit={10} />
              )}
            </section>
          )}

          {topConvs.length > 0 && (
            <section className="ov-card" aria-labelledby="ov-busiest">
              <div className="ov-head">
                <h2 id="ov-busiest">Busiest conversations</h2>
                <SourceTag
                  id="src-busiest"
                  source="tshark"
                  title="How conversations are worked out"
                >
                  <p className="mb-0">
                    tshark groups packets into conversations by their two endpoints and ports, both
                    directions together. These are the ones that carried the most bytes.
                  </p>
                </SourceTag>
                <button
                  type="button"
                  className={cn(buttonVariants({ variant: 'link', size: 'sm' }), 'p-0 ml-auto')}
                  onClick={() => navigate(`/analysis/${fileId}/conversations`)}
                >
                  All conversations
                </button>
              </div>
              <ol className="ov-busiest">
                {topConvs.map((c, i) => (
                  <li key={c.id ?? i}>
                    <span className="ov-busiest-hosts">{ends(c)}</span>
                    <span className="ov-busiest-app">
                      {c.appName ??
                        (typeof c.protocol === 'string' ? c.protocol : c.protocol?.name)}
                    </span>
                    <span className="ov-bar" aria-hidden="true">
                      <span style={{ width: `${Math.max(2, (c.totalBytes / maxConv) * 100)}%` }} />
                    </span>
                    <span className="ov-busiest-bytes">{formatBytes(c.totalBytes)}</span>
                  </li>
                ))}
              </ol>
            </section>
          )}
        </div>

        {/* Right: what to look at. */}
        <div className="ov-col">
          <section
            className={`ov-card${flagged.total > 0 ? ' ov-card-warn' : ''}`}
            aria-labelledby="ov-look"
          >
            <div className="ov-head">
              <h2 id="ov-look">Needs a look</h2>
              <SourceTag
                id="src-look"
                source="nDPI, Suricata and your rules"
                title="How conversations are flagged"
              >
                <p className="mb-2">A conversation is flagged when any of these mark it:</p>
                <ul className="mb-2 pl-4">
                  <li>
                    <strong>nDPI risks</strong>: built-in heuristics, e.g. clear-text credentials or
                    a known-malicious TLS fingerprint.
                  </li>
                  <li>
                    <strong>Suricata</strong>: the Emerging Threats Open signatures, when Suricata
                    was on for this capture.
                  </li>
                  <li>
                    <strong>Custom rules</strong>: your detection rules (Settings › Detection rules,
                    and this capture's own).
                  </li>
                </ul>
              </SourceTag>
            </div>
            <SuricataRulesetNote className="mb-2" />
            {flagged.total === 0 ? (
              <p className="text-sm text-muted-foreground mb-0">Nothing flagged in this capture.</p>
            ) : (
              <>
                <button
                  type="button"
                  className="ov-flagged"
                  onClick={() => navigate(`/analysis/${fileId}/conversations?hasRisks=true`)}
                >
                  <b>{flagged.total}</b>
                  <span>
                    flagged conversation{flagged.total === 1 ? '' : 's'}
                    <small>
                      {flagged.risks} by nDPI risks · {flagged.suricata} by Suricata ·{' '}
                      {flagged.custom} by custom rules
                    </small>
                  </span>
                </button>
                {riskTypes.length > 0 && (
                  <div className="ov-sub">
                    <h3>Risks flagged by nDPI</h3>
                    <div className="flex flex-wrap gap-2">
                      {riskTypes.map(risk => (
                        <button
                          key={risk}
                          className={cn(
                            badgeVariants({ variant: 'secondary' }),
                            'rounded-full border-0 ov-badge'
                          )}
                          style={{
                            backgroundColor: RISK_BADGE.bg,
                            color: RISK_BADGE.text,
                            cursor: 'pointer',
                          }}
                          title="Click to filter conversations by this risk flag"
                          onClick={() =>
                            navigate(
                              `/analysis/${fileId}/conversations?riskTypes=${encodeURIComponent(risk)}`
                            )
                          }
                        >
                          {risk}
                        </button>
                      ))}
                    </div>
                  </div>
                )}
                <div className="ov-sub">
                  <h3>Custom rules matched</h3>
                  {triggeredRules.length === 0 ? (
                    <p className="text-sm mb-0">
                      None.{' '}
                      <button
                        type="button"
                        className={cn(
                          buttonVariants({ variant: 'link', size: 'sm' }),
                          'p-0 align-baseline'
                        )}
                        onClick={() => navigate(`/analysis/${fileId}/file`)}
                      >
                        Add a rule for this capture
                      </button>
                    </p>
                  ) : (
                    <div className="flex flex-wrap gap-2">
                      {triggeredRules.map(rule => {
                        const { bg, text } = getSeverityColor(signatureSeverities[rule]);
                        return (
                          <button
                            key={rule}
                            className={cn(
                              badgeVariants({ variant: 'secondary' }),
                              'rounded-full border-0 ov-badge'
                            )}
                            style={{ backgroundColor: bg, color: text, cursor: 'pointer' }}
                            title="Click to filter conversations by this rule"
                            onClick={() =>
                              navigate(
                                `/analysis/${fileId}/conversations?customSignatures=${encodeURIComponent(rule)}${ctxQuery}`
                              )
                            }
                          >
                            {rule.replace(/_/g, ' ')}
                            <RuleScopeTag scope={signatureScopes[rule]} />
                          </button>
                        );
                      })}
                    </div>
                  )}
                </div>
              </>
            )}
            {extractedFilesCount != null && extractedFilesCount > 0 && (
              <button
                type="button"
                className={cn(buttonVariants({ variant: 'link', size: 'sm' }), 'p-0 mt-2')}
                onClick={() => navigate(`/analysis/${fileId}/artifacts/files`)}
              >
                {extractedFilesCount} file{extractedFilesCount === 1 ? '' : 's'} found in the
                traffic
              </button>
            )}
            <CaptureQualityNote fileId={fileId} />
          </section>

          {/* Investigation Summary — deterministic answers surfaced at a glance (#813 slice 4). */}
          {(answers.length > 0 || considered.length > 0) && (
            <ConfirmedFindingsPanel
              answers={answers}
              unknowns={unknowns}
              considered={considered}
              fileId={fileId}
            />
          )}

          {/* The protocols worth opening, by the question they help answer (#1292). */}
          {fileId && <WorthALookCard fileId={fileId} categories={categories} />}

          {/* The 14 ATT&CK tactics at a glance, linking to the ATT&CK tab (#1478). */}
          {fileId && <AttackOverviewCard fileId={fileId} categories={categories} />}
          {fileId && <TlsHygieneCard fileId={fileId} />}

          {
            <section className="ov-card" aria-labelledby="ov-apps">
              {
                <div className="ov-sub ov-sub-first">
                  <div className="ov-head">
                    <h2 id="ov-apps">Applications detected</h2>
                    <SourceTag id="src-apps" source="nDPI" title="How applications are detected">
                      {ndpiPopoverBody}
                    </SourceTag>
                  </div>
                  {data.detectedApplicationsTruncated && (
                    <p className="text-sm text-muted-foreground mb-2">
                      Showing the top {detectedApps.length}.
                    </p>
                  )}
                  <div className="flex flex-wrap gap-2">
                    {detectedApps.length === 0 && (
                      <p className="text-sm text-muted-foreground mb-0">
                        No applications detected.
                      </p>
                    )}
                    {detectedApps.map(app => {
                      const appColor = getAppColor(app.name);
                      return (
                        <button
                          key={app.name}
                          className={cn(
                            badgeVariants({ variant: 'secondary' }),
                            'rounded-full border-0 ov-badge'
                          )}
                          style={{
                            backgroundColor: appColor,
                            color: getTextColor(appColor),
                            cursor: 'pointer',
                          }}
                          title={`${(app.packetCount ?? 0).toLocaleString()} packets · ${((app.bytes ?? 0) / 1024).toFixed(1)} KB — click for details`}
                          onClick={() =>
                            setEntityModal({ type: 'APPLICATION', key: app.name, name: app.name })
                          }
                        >
                          {app.name}
                        </button>
                      );
                    })}
                  </div>
                </div>
              }
              {
                <div className="ov-sub">
                  <div className="ov-head">
                    <h3>Dissected protocols</h3>
                    <SourceTag id="src-l7" source="tshark" title="How protocols are dissected">
                      {l7PopoverBody}
                    </SourceTag>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {(data.detectedL7Protocols?.length ?? 0) === 0 && (
                      <p className="text-sm text-muted-foreground mb-0">
                        No protocols dissected beyond the transport layer.
                      </p>
                    )}
                    {(data.detectedL7Protocols ?? []).map(proto => {
                      const bg = getL7ProtocolColor(proto);
                      return (
                        <button
                          key={proto}
                          className={cn(
                            badgeVariants({ variant: 'secondary' }),
                            'rounded-full border-0 ov-badge'
                          )}
                          style={{
                            backgroundColor: bg,
                            color: getTextColor(bg),
                            cursor: 'pointer',
                          }}
                          title="Click for details"
                          onClick={() =>
                            setEntityModal({ type: 'PROTOCOL', key: proto, name: proto })
                          }
                        >
                          {proto}
                        </button>
                      );
                    })}
                  </div>
                </div>
              }
            </section>
          }

          {hostTops.length > 0 && (
            <section className="ov-card" aria-labelledby="ov-hosts">
              <div className="ov-head">
                <h2 id="ov-hosts">Where the hosts are</h2>
                <SourceTag id="src-hosts" source="the network map" title="How hosts are grouped">
                  <p className="mb-0">
                    The same groups the network map draws: networks found in the capture (VLANs,
                    DHCP and DNS names), your internal ranges and your own map edits. Internet hosts
                    are grouped by the names they were looked up by.
                  </p>
                </SourceTag>
                <button
                  type="button"
                  className={cn(buttonVariants({ variant: 'link', size: 'sm' }), 'p-0 ml-auto')}
                  onClick={() => navigate(`/analysis/${fileId}/network-diagram`)}
                >
                  Network map
                </button>
              </div>
              {hostTops.map(top => (
                <div key={top.id} className="ov-sub ov-sub-first ov-hosts">
                  <h3>
                    {top.label}{' '}
                    <span className="text-muted-foreground font-normal">· {groupSize(top)}</span>
                  </h3>
                  {(() => {
                    // The biggest groups first; past HOSTS_SHOWN, the rest are one click away.
                    const rows = (top.children.length ? [...top.children] : [top]).sort(
                      (a, b) => groupSize(b) - groupSize(a)
                    );
                    const open = hostsOpen.has(top.id);
                    const shown = open ? rows : rows.slice(0, HOSTS_SHOWN);
                    return (
                      <>
                        <ul>
                          {shown.map(g => (
                            <li key={g.id}>
                              <span>{g.label}</span>
                              <b>{groupSize(g)}</b>
                            </li>
                          ))}
                        </ul>
                        {rows.length > HOSTS_SHOWN && (
                          <button
                            type="button"
                            className={cn(buttonVariants({ variant: 'link', size: 'sm' }), 'p-0')}
                            onClick={() =>
                              setHostsOpen(prev => {
                                const next = new Set(prev);
                                if (open) next.delete(top.id);
                                else next.add(top.id);
                                return next;
                              })
                            }
                          >
                            {open ? 'Show fewer' : `Show all ${rows.length}`}
                          </button>
                        )}
                      </>
                    );
                  })()}
                </div>
              ))}
            </section>
          )}
        </div>
      </div>

      {/* Two networks on one range in this capture (#462): a note, after the rest. */}
      <NetworkSegmentsPanel fileId={fileId} />

      {entityModal && (
        <EntityDetailModal
          entityType={entityModal.type}
          entityKey={entityModal.key}
          displayName={entityModal.name}
          fileId={fileId}
          badge={
            entityModal.type === 'APPLICATION' ? (
              <span
                className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium whitespace-nowrap"
                style={{
                  backgroundColor: getAppColor(entityModal.name),
                  color: getTextColor(getAppColor(entityModal.name)),
                  fontSize: '0.75rem',
                }}
              >
                App
              </span>
            ) : (
              <span
                className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium whitespace-nowrap"
                style={{
                  backgroundColor: getL7ProtocolColor(entityModal.name),
                  color: getTextColor(getL7ProtocolColor(entityModal.name)),
                  fontSize: '0.75rem',
                }}
              >
                Protocol
              </span>
            )
          }
          onViewConversations={
            entityModal.type === 'APPLICATION'
              ? () =>
                  navigate(
                    `/analysis/${fileId}/conversations?app=${encodeURIComponent(entityModal.key)}`
                  )
              : () =>
                  navigate(
                    `/analysis/${fileId}/conversations?l7Protocols=${encodeURIComponent(entityModal.key)}`
                  )
          }
          onClose={() => setEntityModal(null)}
        />
      )}
    </div>
  );
};
