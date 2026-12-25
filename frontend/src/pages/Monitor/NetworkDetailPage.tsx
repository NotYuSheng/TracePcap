import { TopTalkersPanel } from '@components/monitor/TopTalkersPanel/TopTalkersPanel';
import { AttackDriftPanel } from '@components/monitor/AttackDriftPanel/AttackDriftPanel';
import { formatClock, formatDate } from '@/utils/formatters/time';

import { useEffect, useState } from 'react';
import { Link, useNavigate, useParams, useSearchParams } from 'react-router-dom';
import { Button, buttonVariants } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Label } from '@/components/ui/label';
import { NativeSelect } from '@/components/ui/native-select';
import { PermissionLock } from '@components/common/PermissionLock';
import { usePermission } from '@/features/me/useMe';
import { Spinner } from '@components/common/Spinner/Spinner';
import { Alert } from '@components/common/Alert';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { CaptureSpanSlider } from '@/components/monitor/CaptureSpanSlider';
import type { CaptureSpan } from '@/features/monitor/utils/timelineMap';
import { SnapshotMap } from '@/components/monitor/SnapshotMap';
import { SideDrawer } from '@components/common/SideDrawer';
import { DeviceDriftPanel } from '@/components/monitor/DeviceDriftPanel/DeviceDriftPanel';
import { ProtocolDriftPanel } from '@/components/monitor/ProtocolDriftPanel/ProtocolDriftPanel';
import { IpDriftPanel } from '@/components/monitor/IpDriftPanel/IpDriftPanel';
import { monitorService } from '@/features/monitor/services/monitorService';
import { NetworkSettingsModal } from '@/components/monitor/NetworkSettingsModal/NetworkSettingsModal';
import { NetworkRulesModal } from '@/features/detectionRules/NetworkRulesModal';
import { NetworkAddressConfigModal } from '@/features/networkAddress/NetworkAddressConfigModal';
import { NetworkDevicesModal } from '@/features/networkDevices/NetworkDevicesModal';
import { SubnetsPanel } from '@/components/monitor/SubnetsPanel/SubnetsPanel';
import { BaselineDefinitionPanel } from '@/components/monitor/BaselineDefinitionPanel/BaselineDefinitionPanel';
import { ExternalEventsPanel } from '@/components/monitor/ExternalEventsPanel/ExternalEventsPanel';
import { NetworkAnnotationsPanel } from '@/components/monitor/NetworkAnnotationsPanel/NetworkAnnotationsPanel';
import { NetworkInsightsPanel } from '@/components/monitor/NetworkInsightsPanel/NetworkInsightsPanel';
import { AddSnapshotModal } from '@/components/monitor/AddSnapshotModal/AddSnapshotModal';
import { ManagePcapsModal } from '@/components/monitor/ManagePcapsModal/ManagePcapsModal';
import { SnapshotTrafficChart } from '@/components/monitor/SnapshotTrafficChart/SnapshotTrafficChart';
import { useNetworkDetailData } from './hooks/useNetworkDetailData';
import { MonitorInfoCard } from './components/MonitorInfoCard';
import { AnalysisRail, type RailItem } from '@pages/Analysis/AnalysisRail';
import { ChangeList } from '@/components/monitor/ChangeList';
import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';
import './NetworkDetailPage.css';
import { NetworkTimeline } from './components/NetworkTimeline';
import { SourceTag } from '@components/common/SourceTag';
import { NetworkArtifacts } from './components/NetworkArtifacts';
import { cn } from '@/lib/utils';
import { PlusIcon, RotateCwIcon, SettingsIcon } from 'lucide-react';

export const NetworkDetailPage = () => {
  const { networkId } = useParams<{ networkId: string }>();
  const navigate = useNavigate();

  const data = useNetworkDetailData(networkId);
  const {
    network,
    snapshots,
    changeEvents,
    definitions,
    externalEvents,
    annotations,
    insight,
    subnets,
    loading,
    error,
    lastUpdated,
    pollInterval,
    setPollInterval,
    reload,
  } = data;

  // `?add=1` (from the networks table's "Add a capture") opens the add dialog straight away.
  const [showAddSnapshot, setShowAddSnapshot] = useState(
    () => new URLSearchParams(window.location.search).get('add') === '1'
  );
  const [showManage, setShowManage] = useState(false);
  // The overview map: the latest capture, or every device across the timeline, faded if gone (#510).
  const [mapScope, setMapScope] = useState<'latest' | 'timeline'>('latest');
  // The part of the timeline the map covers (#367); null is all of it.
  const [mapSpan, setMapSpan] = useState<CaptureSpan | null>(null);
  const addCaptures = usePermission('NETWORK_CAPTURES');
  // Set up moved into the Settings drawer; its old links open it.
  const [showSettings, setShowSettings] = useState(() =>
    ['setup', 'expected', 'subnets'].includes(
      new URLSearchParams(window.location.search).get('section') ?? ''
    )
  );
  const [showAddresses, setShowAddresses] = useState(false);
  const [showDevices, setShowDevices] = useState(false);
  const [showRules, setShowRules] = useState(false);
  const [showInactivity, setShowInactivity] = useState(false);
  const [showNotes, setShowNotes] = useState(false);
  const [showEvents, setShowEvents] = useState(false);
  const [inventoryTab, setInventoryTab] = useState<'devices' | 'addresses' | 'apps' | 'attack'>(
    'devices'
  );

  const [params, setParams] = useSearchParams();
  const sectionParam = params.get('section');

  // Device totals for the overview.
  const [deviceCounts, setDeviceCounts] = useState<{
    all: number;
    irregular: number;
    privateMac: number;
  } | null>(null);
  const snapshotCount = snapshots.length;
  useEffect(() => {
    if (!networkId) return;
    let alive = true;
    apiClient
      .get<{ all: number; irregular: number; privateMac: number }>(
        API_ENDPOINTS.NETWORK_DEVICE_COUNTS(networkId)
      )
      .then(r => {
        if (alive) setDeviceCounts(r.data);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, [networkId, snapshotCount]);

  if (loading) {
    return (
      <div className="mx-auto w-full max-w-screen-xl px-3 py-12 text-center">
        <Spinner animation="border" className="text-primary" />
      </div>
    );
  }

  if (error || !network) {
    return (
      <div className="mx-auto w-full max-w-screen-xl px-3 py-6">
        <Alert variant="danger">{error ?? 'Network not found.'}</Alert>
        <Button variant="secondary" type="button" onClick={() => navigate('/monitor')}>
          Back to Monitor
        </Button>
      </div>
    );
  }

  const first = snapshots[0];
  const last = snapshots[snapshots.length - 1];
  const day = (sn?: { startTime: string | null; addedAt: string }) =>
    sn ? formatDate(sn.startTime ?? sn.addedAt) : '';
  const toReview = network.criticalChanges + network.warningChanges;
  const latestChanges = last
    ? changeEvents.filter(e => e.toSnapshotId === last.id && !e.reviewed)
    : [];

  const railItems: RailItem[] = [
    { key: 'overview', label: 'Overview', short: 'Overview', icon: 'bi-grid-1x2' },
    {
      key: 'timeline',
      label: 'Timeline: captures, changes, notes and events',
      short: 'Timeline',
      icon: 'bi-clock-history',
      badge: toReview || undefined,
    },
    {
      key: 'inventory',
      label: 'Devices, addresses and apps',
      short: 'Inventory',
      icon: 'bi-pc-display',
    },
    {
      key: 'artifacts',
      label: "Artifacts: what the network's captures revealed",
      short: 'Artifacts',
      icon: 'bi-collection',
    },
  ];
  // Older links name sections that were folded together; send them to the tab that holds them.
  const FOLDED: Record<string, string> = {
    changes: 'timeline',
    captures: 'timeline',
    notes: 'timeline',
    events: 'timeline',
    insights: 'overview',
    devices: 'inventory',
    addresses: 'inventory',
    apps: 'inventory',
    setup: 'overview',
    expected: 'overview',
    subnets: 'overview',
  };
  const wanted = sectionParam ? (FOLDED[sectionParam] ?? sectionParam) : null;
  const section = railItems.some(i => i.key === wanted) ? wanted! : 'overview';
  const pick = (key: string) =>
    setParams(key === 'overview' ? {} : { section: key }, { replace: true });
  const ordered = [...snapshots].sort((a, b) => a.snapshotOrder - b.snapshotOrder);
  const latest = ordered[ordered.length - 1] ?? null;
  const beforeLatest = ordered.length > 1 ? ordered[ordered.length - 2] : null;
  // Kept inside the captures there are now (one may have been removed since it was picked).
  const span: CaptureSpan = {
    from: Math.min(mapSpan?.from ?? 0, Math.max(0, ordered.length - 1)),
    to: Math.min(mapSpan?.to ?? ordered.length - 1, Math.max(0, ordered.length - 1)),
  };
  const timelineMap = mapScope === 'timeline' && ordered.length > 1;
  const mapSnapshot = timelineMap ? ordered[span.to] : latest;

  return (
    <div className="network-page">
      <div className="analysis-shell">
        <AnalysisRail
          items={railItems}
          active={section}
          onSelect={pick}
          label="Network sections"
          storageKey="tracepcap.networkRail.expanded"
        />
        <div className="analysis-main">
          {/* The capture bar: which network, its facts, and the page-wide actions. */}
          <header className="analysis-capture-bar">
            <div className="analysis-capture-id">
              <div className="analysis-capture-crumb text-[12px]">
                <Link to="/monitor">Monitor</Link> <span className="text-muted-foreground">/</span>
              </div>
              <h1 className="analysis-capture-name">{network.name}</h1>
              <div className="analysis-capture-facts">
                {snapshots.length === 0
                  ? 'No captures yet'
                  : `${snapshots.length} capture${snapshots.length === 1 ? '' : 's'} · ${day(first)}${snapshots.length > 1 ? ` to ${day(last)}` : ''}`}
                {network.description && <> · {network.description}</>}
              </div>
            </div>
            <div className="analysis-capture-actions flex flex-wrap items-center gap-y-2.5 gap-x-3.5">
              {toReview > 0 && (
                <button
                  type="button"
                  className="network-review-pill h-7 py-0 px-3 border-0 rounded-[14px] bg-[#fef3c7] text-[#92400e] text-[0.8rem] font-semibold dark:bg-[rgba(252,_211,_77,_0.16)] dark:text-[#fcd34d]"
                  onClick={() => pick('timeline')}
                >
                  {toReview} to review
                </button>
              )}
              {lastUpdated && (
                <small className="text-muted-foreground">Updated {formatClock(lastUpdated)}</small>
              )}
              <Button
                variant="outline"
                type="button"
                size="sm"
                onClick={() => reload(false)}
                aria-label="Refresh now"
              >
                <RotateCwIcon aria-hidden="true" />
              </Button>
              <Button
                variant="outline"
                type="button"
                size="sm"
                onClick={() => setShowSettings(true)}
              >
                <SettingsIcon aria-hidden="true" className="mr-1" />
                Settings
              </Button>
              <Button
                type="button"
                size="sm"
                onClick={() => setShowAddSnapshot(true)}
                disabled={!addCaptures.allowed}
              >
                <PlusIcon aria-hidden="true" className="mr-1" />
                Add a capture
              </Button>
              <PermissionLock action="NETWORK_CAPTURES" className="self-center" />
            </div>
          </header>
          <main
            className="analysis-body"
            aria-label={railItems.find(i => i.key === section)?.label}
          >
            {section === 'overview' && (
              <div className="flex flex-col gap-6">
                <div className="network-stats grid [grid-template-columns:repeat(3,_minmax(0,_1fr))] gap-3.5">
                  <div className="network-stat">
                    <div className="network-stat-label">Captures</div>
                    <div className="network-stat-value">{snapshots.length}</div>
                    <div className="network-stat-sub">
                      {last ? `last: ${last.fileName}` : 'none yet'}
                    </div>
                  </div>
                  <div className="network-stat">
                    <div className="network-stat-label">Devices</div>
                    <div className="network-stat-value">{deviceCounts?.all ?? '…'}</div>
                    <div className="network-stat-sub">
                      {deviceCounts
                        ? `${deviceCounts.irregular} irregular · ${deviceCounts.privateMac} private MAC`
                        : ''}
                    </div>
                  </div>
                  <button
                    type="button"
                    className={`network-stat network-stat-button${toReview > 0 ? ' network-stat-warn' : ''}`}
                    onClick={() => pick('timeline')}
                  >
                    <div className="network-stat-label">To review</div>
                    <div className="network-stat-value">{toReview}</div>
                    <div className="network-stat-sub">
                      {network.criticalChanges > 0
                        ? `${network.criticalChanges} critical`
                        : 'unreviewed changes'}
                    </div>
                  </button>
                </div>

                <Card>
                  <CardContent>
                    <div className="flex items-baseline gap-2 flex-wrap mb-2">
                      <h2 className="h6 mb-0">What changed in the latest capture</h2>
                      {last && (
                        <span className="text-sm text-muted-foreground">
                          {last.fileName} · {day(last)}
                        </span>
                      )}
                      <button
                        type="button"
                        className={cn(
                          buttonVariants({ variant: 'link', size: 'sm' }),
                          'p-0 ml-auto'
                        )}
                        onClick={() => pick('timeline')}
                      >
                        All changes
                      </button>
                    </div>
                    {snapshots.length < 2 ? (
                      <p className="text-sm text-muted-foreground mb-0">
                        {snapshots.length === 0
                          ? 'Add a capture of this network. The first one becomes the baseline.'
                          : 'This is the baseline. Add the next capture to see what changed.'}
                      </p>
                    ) : latestChanges.length === 0 ? (
                      <p className="text-sm text-muted-foreground mb-0">
                        Nothing new to review from this capture.
                      </p>
                    ) : (
                      <ChangeList
                        events={latestChanges}
                        snapshots={snapshots}
                        onPatch={data.handlePatchChange}
                        reviewFilter={false}
                      />
                    )}
                  </CardContent>
                </Card>

                {latest && (
                  <div className="network-overview-stack">
                    <Card>
                      <CardContent>
                        <div className="flex items-baseline gap-2 flex-wrap mb-2">
                          <h2 className="h6 mb-0">
                            Network map ·{' '}
                            {mapScope === 'timeline' ? 'whole timeline' : 'latest capture'}
                          </h2>
                          <span className="text-sm text-muted-foreground">
                            {timelineMap
                              ? `${ordered.length} captures, ${day(ordered[0])} to ${day(latest)}`
                              : `${latest.fileName} · ${day(latest)}`}
                          </span>
                          {ordered.length > 1 && (
                            <ToggleGroup
                              type="single"
                              variant="outline"
                              size="sm"
                              aria-label="Which captures the map shows"
                              value={mapScope}
                              onValueChange={v => v && setMapScope(v as 'latest' | 'timeline')}
                            >
                              <ToggleGroupItem value="latest">Latest capture</ToggleGroupItem>
                              <ToggleGroupItem value="timeline">Whole timeline</ToggleGroupItem>
                            </ToggleGroup>
                          )}
                          <button
                            type="button"
                            className={cn(
                              buttonVariants({ variant: 'link', size: 'sm' }),
                              'p-0 ml-auto'
                            )}
                            onClick={() => pick('timeline')}
                          >
                            Open in Timeline
                          </button>
                        </div>
                        {timelineMap && (
                          <CaptureSpanSlider ordered={ordered} span={span} onChange={setMapSpan} />
                        )}
                        <SnapshotMap
                          key={`${latest.id}-${mapScope}`}
                          networkId={network.id}
                          snapshot={mapSnapshot ?? latest}
                          previous={beforeLatest}
                          timeline={timelineMap ? ordered : undefined}
                          span={timelineMap ? span : undefined}
                          settings={network.settings}
                          changeEvents={changeEvents}
                          height={460}
                        />
                      </CardContent>
                    </Card>
                    <Card>
                      <CardContent>
                        <div className="flex items-center mb-2">
                          <h2 className="h6 mb-0">Insights</h2>
                          <SourceTag
                            id="network-insights-info"
                            title="Network Insights"
                            kind="How it works"
                            source="the LLM"
                            docs="features/network-monitor"
                            className="ml-2"
                          >
                            <p className="mb-2">
                              Clicking <strong>Generate</strong> sends your network's snapshots,
                              change events, device roles, external events, and analyst annotations
                              to the configured LLM. It returns a structured narrative explaining
                              observed behaviour in operational context.
                            </p>
                            <p className="font-semibold mb-1">Output sections</p>
                            <ul className="mb-2 pl-4">
                              <li className="mb-1">
                                <strong>Summary</strong> — one-paragraph overview of the period
                              </li>
                              <li className="mb-1">
                                <strong>Narrative</strong> — detailed section-by-section analysis
                              </li>
                              <li className="mb-1">
                                <strong>Anomalies</strong> — flagged deviations with severity
                              </li>
                              <li className="mb-1">
                                <strong>Correlations</strong> — links between external events and
                                network changes
                              </li>
                              <li>
                                <strong>Recommendations</strong> — suggested follow-up actions
                              </li>
                            </ul>
                            <p className="mb-0 text-muted-foreground italic">
                              Assign device roles and add external events first to get richer, more
                              contextual insights.
                            </p>
                          </SourceTag>
                        </div>
                        <NetworkInsightsPanel
                          insight={insight}
                          llmAvailable={true}
                          onGenerate={data.handleGenerateInsights}
                          job={data.insightJob}
                          onCancelJob={data.cancelInsightJob}
                        />
                      </CardContent>
                    </Card>
                  </div>
                )}

                {snapshots.length >= 2 && (
                  <Card>
                    <CardContent>
                      <h2 className="h6 mb-4">Traffic</h2>
                      <SnapshotTrafficChart snapshots={snapshots} />
                    </CardContent>
                  </Card>
                )}

                {snapshots.length >= 1 && networkId && (
                  <Card>
                    <CardContent>
                      <h2 className="h6 mb-4">Top talkers</h2>
                      <TopTalkersPanel
                        networkId={networkId}
                        snapshots={snapshots}
                        settings={network.settings}
                      />
                    </CardContent>
                  </Card>
                )}

                <MonitorInfoCard />
              </div>
            )}

            {section === 'timeline' && (
              <NetworkTimeline
                networkId={network.id}
                snapshots={snapshots}
                changeEvents={changeEvents}
                externalEvents={externalEvents}
                annotations={annotations}
                onPatchChange={data.handlePatchChange}
                onSnapshotUpdated={data.handleSnapshotUpdated}
                onTimelineChanged={() => reload(false)}
                onAddNote={() => setShowNotes(true)}
                onAddEvent={() => setShowEvents(true)}
                onManage={() => setShowManage(true)}
              />
            )}

            {section === 'artifacts' && networkId && (
              <NetworkArtifacts networkId={networkId} snapshotCount={snapshots.length} />
            )}
            {section === 'inventory' && (
              <Card className="network-inventory">
                <div
                  className="network-inventory-tabs flex flex-wrap gap-1 py-0 px-4 border-b border-b-(--tp-border)"
                  role="tablist"
                  aria-label="Inventory"
                >
                  {(
                    [
                      ['devices', 'Devices', deviceCounts?.all],
                      ['addresses', 'Addresses', undefined],
                      ['apps', 'Apps and protocols', undefined],
                      ['attack', 'ATT&CK', undefined],
                    ] as const
                  ).map(([key, label, count]) => (
                    <button
                      key={key}
                      type="button"
                      role="tab"
                      aria-selected={inventoryTab === key}
                      className={`network-inventory-tab${inventoryTab === key ? ' active' : ''}`}
                      onClick={() => setInventoryTab(key)}
                    >
                      {label}
                      {count !== undefined && (
                        <span className="network-inventory-count text-[0.72rem] py-0 px-1.5 rounded-[8px] bg-(--tp-bg-subtle)">
                          {count}
                        </span>
                      )}
                    </button>
                  ))}
                </div>
                <CardContent role="tabpanel">
                  {inventoryTab === 'devices' && (
                    <DeviceDriftPanel snapshots={snapshots} settings={network.settings} />
                  )}
                  {inventoryTab === 'addresses' && (
                    <IpDriftPanel
                      networkId={networkId}
                      snapshots={snapshots}
                      subnets={subnets}
                      settings={network.settings}
                    />
                  )}
                  {inventoryTab === 'attack' && networkId && (
                    <AttackDriftPanel networkId={networkId} snapshots={snapshots} />
                  )}
                  {inventoryTab === 'apps' && (
                    <ProtocolDriftPanel snapshots={snapshots} settings={network.settings} />
                  )}
                </CardContent>
              </Card>
            )}
          </main>
        </div>
      </div>

      <SideDrawer
        show={showSettings}
        onHide={() => setShowSettings(false)}
        title="Network settings"
        titleId="network-settings-title"
        className="network-settings-drawer"
      >
        <section className="network-settings-section">
          <div className="flex items-center mb-2">
            <h3 className="h6 mb-0">Expected state</h3>
            <SourceTag
              id="baseline-definitions-info"
              title="Baseline Definitions"
              kind="How it works"
              source="your entries"
              docs="features/network-monitor"
              className="ml-2"
            >
              <p className="mb-2 text-muted-foreground">
                Manually declare what is <em>expected</em> on this network. Entries here suppress
                false-positive change events for known-good devices, bindings, and services.
              </p>
              <ul className="mb-0 pl-4">
                <li className="mb-1">
                  <strong>Device (MAC)</strong> — a MAC address that is authorised on the network
                </li>
                <li className="mb-1">
                  <strong>IP ↔ MAC Binding</strong> — a fixed IP-to-MAC mapping (e.g. a static DHCP
                  lease)
                </li>
                <li className="mb-1">
                  <strong>Gateway IP</strong> — the expected default gateway address
                </li>
                <li className="mb-1">
                  <strong>Protocol</strong> — a layer-7 protocol that is always expected
                </li>
                <li className="mb-1">
                  <strong>Application</strong> — an application name that is always expected
                </li>
                <li>
                  <strong>VPN Fingerprint</strong> — a VPN risk type that is authorised on this
                  network
                </li>
              </ul>
            </SourceTag>
          </div>
          <BaselineDefinitionPanel
            networkId={network.id}
            definitions={definitions}
            onAdd={data.handleAddDefinition}
            onDelete={data.handleDeleteDefinition}
          />
        </section>
        <section className="network-settings-section">
          <div className="flex items-center mb-2">
            <h3 className="h6 mb-0">Subnets</h3>
            <SourceTag
              id="subnet-definitions-info"
              title="How Subnet Detection Works"
              width={400}
              kind="How it works"
              source="this snapshot's private addresses"
              docs="features/network-monitor"
              className="ml-2"
            >
              <p className="mb-2">
                The scanner collects all <strong>private IP addresses</strong> (RFC 1918:{' '}
                <code>10.x</code>, <code>172.16–31.x</code>, <code>192.168.x</code>) seen in the
                snapshot's host classifications. For each observed IP, candidate CIDRs at every
                prefix length from /20 to /29 are generated and scored by{' '}
                <strong>host density</strong> (observed hosts ÷ subnet capacity). A greedy
                non-overlapping selection picks the highest-density candidates, preferring tighter,
                more specific prefixes.
              </p>
              <p className="mb-2">
                <strong>Scan All Snapshots</strong> runs detection across every snapshot and adds a{' '}
                <strong>Consistency</strong> score — subnets seen in more snapshots float to the
                top. Single-snapshot candidates are flagged in amber.
              </p>
              <p className="mb-2">
                <strong>Per-snapshot overrides.</strong> Individual snapshots can carry their own
                subnet list that shadows the global definitions for that snapshot's change
                detection. Set them from a capture's <em>Subnets</em> tab in the Timeline.
              </p>
              <p className="font-semibold mb-1">Limitations</p>
              <ul className="mb-0 pl-4">
                <li className="mb-1">
                  <strong>Prefix range /20–/29 only.</strong> Very large blocks or micro-segments
                  (/30–/32) are outside the search range.
                </li>
                <li className="mb-1">
                  <strong>No routing topology awareness.</strong> Infers from observed host
                  distribution only — no VLAN or gateway knowledge.
                </li>
                <li className="mb-1">
                  <strong>Small subnets are dropped.</strong> Segments with fewer than 3 classified
                  hosts will not appear.
                </li>
                <li className="mb-1">
                  <strong>Only classified hosts count.</strong> Hosts with too little traffic to be
                  fingerprinted are excluded.
                </li>
                <li>
                  <strong>Tunnel &amp; VPN addresses.</strong> Private IPs in VPN overlays are
                  treated the same as LAN hosts.
                </li>
              </ul>
            </SourceTag>
          </div>
          <SubnetsPanel
            networkId={networkId!}
            subnets={subnets}
            snapshots={snapshots}
            onSaved={data.handleSubnetSaved}
            onDeleted={data.handleSubnetDeleted}
            onChanged={() => reload(false)}
          />
        </section>
        <section className="network-settings-section">
          <h3 className="h6 mb-2">More</h3>
          <div className="network-settings-links flex flex-wrap gap-2">
            <Button variant="outline" size="sm" onClick={() => setShowInactivity(true)}>
              When a device counts as gone
            </Button>
            <Button variant="outline" size="sm" onClick={() => setShowRules(true)}>
              Detection rules
            </Button>
            <Button variant="outline" size="sm" onClick={() => setShowAddresses(true)}>
              Address labels
            </Button>
            <Button variant="outline" size="sm" onClick={() => setShowDevices(true)}>
              Device labels
            </Button>
          </div>
          <Label htmlFor="network-refresh" className="text-sm text-muted-foreground mt-4 mb-1">
            Refresh this page
          </Label>
          <NativeSelect
            id="network-refresh"
            size="sm"
            value={pollInterval}
            onChange={e => setPollInterval(Number(e.target.value))}
            style={{ maxWidth: 200 }}
          >
            <option value={10}>Every 10s</option>
            <option value={30}>Every 30s</option>
            <option value={60}>Every 1m</option>
            <option value={300}>Every 5m</option>
            <option value={0}>Manual only</option>
          </NativeSelect>
        </section>
      </SideDrawer>

      <SideDrawer
        show={showNotes}
        onHide={() => setShowNotes(false)}
        title="Notes"
        titleId="network-notes-title"
        wide
      >
        <p className="text-sm text-muted-foreground">
          Free-text notes on this network. Insights read them as context.
        </p>
        <NetworkAnnotationsPanel
          annotations={annotations}
          onAdd={data.handleAddAnnotation}
          onUpdate={data.handleUpdateAnnotation}
          onDelete={data.handleDeleteAnnotation}
        />
      </SideDrawer>

      <SideDrawer
        show={showEvents}
        onHide={() => setShowEvents(false)}
        title="Outside events"
        titleId="network-events-title"
        wide
      >
        <p className="text-sm text-muted-foreground">
          Real-world events (maintenance windows, incidents, policy changes) to line up with what
          changed. Insights take them into account.
        </p>
        <ExternalEventsPanel
          events={externalEvents}
          onAdd={data.handleAddExternalEvent}
          onUpdate={data.handleUpdateExternalEvent}
          onDelete={data.handleDeleteExternalEvent}
        />
      </SideDrawer>

      <ManagePcapsModal
        show={showManage}
        onHide={() => setShowManage(false)}
        snapshots={snapshots}
        onRemove={data.handleRemoveSnapshot}
        onAddSnapshot={() => {
          setShowManage(false);
          setShowAddSnapshot(true);
        }}
      />

      <AddSnapshotModal
        show={showAddSnapshot && addCaptures.allowed}
        onHide={() => setShowAddSnapshot(false)}
        existingFileIds={snapshots.map(s => s.fileId)}
        networkId={networkId}
        onAdd={data.handleAddSnapshot}
      />
      {network && (
        <NetworkRulesModal
          show={showRules}
          networkId={network.id}
          networkName={network.name}
          onHide={() => setShowRules(false)}
        />
      )}
      {network && showDevices && (
        <NetworkDevicesModal
          show={showDevices}
          networkId={network.id}
          networkName={network.name}
          snapshots={snapshots}
          onHide={() => setShowDevices(false)}
        />
      )}
      {network && (
        <NetworkAddressConfigModal
          show={showAddresses}
          networkId={network.id}
          networkName={network.name}
          onHide={() => setShowAddresses(false)}
          onChanged={() => reload(false)}
        />
      )}
      <NetworkSettingsModal
        show={showInactivity}
        onHide={() => setShowInactivity(false)}
        initial={network.settings}
        onSave={async settings => {
          await monitorService.updateNetworkSettings(network.id, settings);
          reload(false);
        }}
      />
    </div>
  );
};
