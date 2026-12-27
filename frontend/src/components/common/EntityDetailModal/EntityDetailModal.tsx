import { ServiceAnnouncementSection } from '@components/common/ServiceAnnouncementSection';
import { formatClock } from '@/utils/formatters/time';
import { useEffect, useState } from 'react';
import { Sheet, SheetContent, SheetHeader, SheetTitle } from '@/components/ui/sheet';
import '@components/common/SideDrawer/SideDrawer.css';
import { useEntityRole } from './hooks/useEntityRole';
import { useEntityStats } from './hooks/useEntityStats';
import { useEntityNote } from './hooks/useEntityNote';
import { useEntityHistory } from './hooks/useEntityHistory';
import { useIpSnapshotHistory } from './hooks/useIpSnapshotHistory';
import { RoleSection } from './sections/RoleSection';
import { Alert } from '@components/common/Alert';
import { HostIdentitySection } from '@components/common/HostIdentitySection';
import { HoneypotRoleSection } from '@components/common/HostIdentitySection/HoneypotRoleSection';
import { LinkAnnouncementSection } from '@components/common/LinkAnnouncementSection';
import { EntityStatsSection } from './sections/EntityStatsSection';
import { SnapshotHistoryTable } from './sections/SnapshotHistoryTable';
import { CaptureHistoryTable } from './sections/CaptureHistoryTable';
import { NotesTab } from './sections/NotesTab';
import { GraphNodeDetailsSection } from './sections/GraphNodeDetailsSection';
import { GraphHistoryTab } from './sections/GraphHistoryTab';
import { GraphNodeIdentityCard } from './sections/GraphNodeIdentityCard';
import { HostDetailModal } from './HostDetailModal';
import {
  findNdpiProtocol,
  protocolReferenceUrl,
  useNdpiProtocols,
} from '@/features/ndpiReference/ndpiReference';
import { ServiceLogTab } from '@components/network/ServiceLogTab/ServiceLogTab';
import { getServiceTab, type ServiceTabConfig } from '@/features/network/serviceTabs';
import type { EntityDetailModalProps, Tab } from './types';
import './EntityDetailModal.css';
import { buttonVariants } from '@/components/ui/button';
import { badgeVariants } from '@/components/ui/badge';
import { cn } from '@/lib/utils';
import {
  ArrowLeftRightIcon,
  ChartColumnIcon,
  ClapperboardIcon,
  MessageCircleMoreIcon,
  StickyNoteIcon,
  X,
} from 'lucide-react';
import { Icon } from '@components/common/Icon';

export function EntityDetailModal({
  entityType,
  entityKey,
  displayName,
  fileId,
  badge,
  isActive,
  lastSeenTime,
  lastSeenFileName,
  onViewConversations,
  snapshots,
  onClose,
  graphNode,
  graphEdges,
  changeHighlight,
  onNavigate,
  graphActions,
}: EntityDetailModalProps) {
  const [activeTab, setActiveTab] = useState<Tab>('details');
  const [nestedIp, setNestedIp] = useState<string | null>(null);

  const showRole = entityType === 'IP' || entityType === 'DEVICE';
  // What nDPI says a protocol or app is (the protocol reference), shown at the top of its drawer.
  const ndpiProtocols = useNdpiProtocols(entityType === 'PROTOCOL' || entityType === 'APPLICATION');

  // Graph context (#578): when a node is supplied, the modal renders the network-graph host detail —
  // traffic counters + Connections table + a History tab + service-role log tabs.
  const isGraph = !!graphNode;
  const serviceTabs: ServiceTabConfig<unknown, unknown>[] = isGraph
    ? (graphNode!.data.serviceRoles ?? [])
        .map(getServiceTab)
        .filter((t): t is ServiceTabConfig<unknown, unknown> => Boolean(t))
    : [];
  const activeServiceTab = serviceTabs.find(t => `svc:${t.role}` === activeTab);
  // A peer/history navigation: route via the caller, then close (the graph is behind this modal).
  const navigateAndClose = (path: string) => {
    onClose();
    onNavigate?.(path);
  };

  // The device on a reused address being looked at (#918 slice 3): a graph node for one device
  // starts on it, and picking another in the identity panel moves the role section with it.
  const nodeDevice = graphNode?.data.occupancy;
  const [device, setDevice] = useState<{ idx?: number; key: string }>({
    idx: nodeDevice?.idx,
    key: nodeDevice?.key ?? entityKey,
  });
  useEffect(() => {
    setDevice({ idx: nodeDevice?.idx, key: nodeDevice?.key ?? entityKey });
  }, [entityKey, nodeDevice?.idx, nodeDevice?.key]);
  const roleKey = entityType === 'IP' ? device.key : entityKey;

  const role = useEntityRole(entityType, roleKey, fileId, showRole);
  const { stats, statsLoading, statsError } = useEntityStats(entityType, entityKey, fileId);
  const note = useEntityNote(entityType, entityKey);
  const { history, historyLoading, historyError } = useEntityHistory(entityType, entityKey);
  const {
    ipSnapHistory,
    ipHistoryLoading,
    reload: reloadIpHistory,
  } = useIpSnapshotHistory(entityType, entityKey, snapshots);

  // If the active service tab is no longer offered (modal reused for a node without that role),
  // fall back to Details so the body never goes blank.
  useEffect(() => {
    const isBaseTab =
      activeTab === 'details' ||
      activeTab === 'notes' ||
      activeTab === 'history' ||
      activeTab === 'identity';
    if (!isBaseTab && !activeServiceTab) setActiveTab('details');
  }, [activeTab, activeServiceTab]);

  const entityLabel =
    entityType === 'PROTOCOL'
      ? 'protocol'
      : entityType === 'APPLICATION'
        ? 'application'
        : entityType === 'DEVICE'
          ? 'device'
          : 'IP address';

  // Compute status badge for monitor context
  const statusBadge =
    isActive != null
      ? (() => {
          if (isActive) {
            return (
              <span
                className={cn(badgeVariants({ variant: 'default' }), 'bg-success ml-2')}
                style={{ fontSize: '0.7rem' }}
              >
                Active
              </span>
            );
          }
          const parsedTime = lastSeenTime ? new Date(lastSeenTime).getTime() : null;
          const days =
            parsedTime !== null && !Number.isNaN(parsedTime)
              ? Math.floor((Date.now() - parsedTime) / 86400000)
              : null;
          const agoText = days != null && days > 0 ? ` · ${days}d ago` : '';
          const tooltip = lastSeenFileName ? `Last seen in ${lastSeenFileName}` : undefined;
          return (
            <span
              className={cn(
                badgeVariants({ variant: 'default' }),
                'bg-secondary ml-2 inline-flex items-center text-secondary-foreground'
              )}
              style={{ fontSize: '0.7rem', gap: '0.5rem' }}
              title={tooltip}
            >
              <span>Inactive{agoText}</span>
              {lastSeenFileName && (
                <span className="font-normal opacity-75 pl-2 border-l border-border">
                  <ClapperboardIcon className="mr-1" aria-hidden="true" />
                  {lastSeenFileName}
                </span>
              )}
            </span>
          );
        })()
      : null;

  const hasFileStats = !!fileId && (entityType === 'APPLICATION' || entityType === 'PROTOCOL');
  const showSnapshotHistory =
    (entityType === 'IP' || entityType === 'DEVICE') && !!snapshots && snapshots.length > 0;

  // The same device on another address in this capture (it moved).
  const moves = (graphNode?.data.moves?.length ?? 0) > 0 && (
    <Alert
      variant="info"
      className="flex items-start gap-2 p-2 mb-4 text-sm"
      data-testid="node-moves"
    >
      <ArrowLeftRightIcon aria-hidden="true" className="mt-1 shrink-0" />
      <div>
        {(graphNode?.data.deviceAddresses?.length ?? 0) > 0 && (
          <div data-testid="node-device-addresses">
            Drawn once for every address it used:{' '}
            {[graphNode!.data.ip, ...graphNode!.data.deviceAddresses!].map((ip, i) => (
              <span key={ip}>
                {i > 0 && ', '}
                <span className="font-mono">{ip}</span>
              </span>
            ))}
          </div>
        )}
        {(graphNode?.data.moves ?? []).map(m => (
          <div key={`${m.direction}${m.ip}${m.at}`}>
            {m.direction === 'to' ? (
              <>
                This device moved to <span className="font-mono">{m.ip}</span> at{' '}
                {formatClock(m.at, { zone: true })}
              </>
            ) : (
              <>
                This device was on <span className="font-mono">{m.ip}</span> before{' '}
                {formatClock(m.at, { zone: true })}
              </>
            )}
            {m.hostname && <> (as {m.hostname})</>}
            <span className="text-muted-foreground"> · same MAC, {m.evidence}</span>
          </div>
        ))}
      </div>
    </Alert>
  );

  // A peer opened from this host: the same identity-card view when the capture is known.
  const nested =
    nestedIp &&
    (fileId ? (
      <HostDetailModal
        fileId={fileId}
        ip={nestedIp}
        onNavigate={onNavigate}
        onClose={() => setNestedIp(null)}
      />
    ) : (
      <EntityDetailModal
        entityType="IP"
        entityKey={nestedIp}
        displayName={nestedIp}
        fileId={fileId}
        onClose={() => setNestedIp(null)}
      />
    ));

  // ── Graph node: an identity card on the left, tabbed detail on the right ────────────────────────
  if (isGraph) {
    const node = graphNode!;
    // A device opened by its MAC (Monitor's inventory) still has a host behind it: its evidence is
    // the host's address's.
    const canIdentify =
      !!fileId &&
      (entityType === 'IP' || (entityType === 'DEVICE' && !node.data.isL2 && !!node.data.ip));
    const tabs: { id: Tab; label: string; icon: string }[] = [
      { id: 'details', label: 'Traffic', icon: 'bi-bar-chart' },
      ...(canIdentify
        ? [{ id: 'identity' as Tab, label: 'Identity evidence', icon: 'bi-fingerprint' }]
        : []),
      { id: 'history', label: 'History', icon: 'bi-clock-history' },
      { id: 'notes', label: 'Notes', icon: 'bi-sticky' },
      ...serviceTabs.map(svc => ({
        id: `svc:${svc.role}` as Tab,
        label: svc.label,
        icon: svc.icon,
      })),
    ];
    return (
      <>
        <Sheet
          open
          onOpenChange={open => {
            if (!open) onClose();
          }}
        >
          <SheetContent
            side="right"
            showCloseButton={false}
            aria-labelledby="entity-detail-title"
            aria-describedby={undefined}
            className="side-drawer side-drawer-host node-dialog gap-0 w-full"
          >
            <div className="p-0 node-dialog-body">
              <GraphNodeIdentityCard
                node={node}
                fileId={fileId}
                identityKey={device.key}
                titleId="entity-detail-title"
                onClose={onClose}
                badges={
                  (badge || statusBadge) && (
                    <>
                      {badge}
                      {statusBadge}
                    </>
                  )
                }
                role={showRole && <RoleSection fileId={fileId} role={role} />}
                extraActions={graphActions}
                onShowEvidence={() => setActiveTab('identity')}
                onShowConversations={() => {
                  if (onViewConversations) {
                    onClose();
                    onViewConversations();
                  } else {
                    navigateAndClose(
                      `/analysis/${fileId}/conversations?ip=${encodeURIComponent(node.data.ip)}`
                    );
                  }
                }}
              />
              <section className="node-detail flex-1 min-w-0 flex flex-col">
                <div className="node-detail-tabs flex items-center gap-3 pt-0 pr-4 pb-0 pl-6 border-b border-b-(--tp-border)">
                  <div
                    role="tablist"
                    aria-label="Host details"
                    className="node-detail-tablist flex-1 flex flex-wrap gap-1"
                  >
                    {tabs.map(t => (
                      <button
                        key={t.id}
                        type="button"
                        role="tab"
                        aria-selected={activeTab === t.id}
                        className={`node-detail-tab${activeTab === t.id ? ' active' : ''}`}
                        onClick={() => setActiveTab(t.id)}
                      >
                        <Icon name={t.icon} aria-hidden="true" className="mr-1" />
                        {t.label}
                        {t.id === 'notes' && note.savedNote && (
                          <span
                            className={cn(
                              badgeVariants({ variant: 'default' }),
                              'bg-warning text-foreground ml-1'
                            )}
                            style={{ fontSize: '0.6rem' }}
                          >
                            1
                          </span>
                        )}
                      </button>
                    ))}
                  </div>
                  <button
                    type="button"
                    className="inline-flex size-8 shrink-0 items-center justify-center rounded-md text-muted-foreground hover:bg-accent hover:text-foreground hidden lg:block"
                    aria-label="Close (Esc)"
                    onClick={onClose}
                  >
                    <X className="size-4" aria-hidden="true" />
                  </button>
                </div>
                <div
                  className="node-detail-body flex-1 overflow-y-auto py-5.5 px-6"
                  role="tabpanel"
                >
                  {activeTab === 'details' && (
                    <>
                      {changeHighlight && (
                        <div
                          className="flex items-center gap-2 rounded p-2 mb-4 text-sm"
                          style={{
                            background: changeHighlight.color + '22',
                            border: `1px solid ${changeHighlight.color}55`,
                          }}
                        >
                          <span
                            style={{
                              width: 10,
                              height: 10,
                              borderRadius: '50%',
                              background: changeHighlight.color,
                              flexShrink: 0,
                              display: 'inline-block',
                            }}
                          />
                          <span style={{ color: changeHighlight.color, fontWeight: 600 }}>
                            {changeHighlight.label}
                          </span>
                          {changeHighlight.description && (
                            <span className="text-muted-foreground">
                              — {changeHighlight.description}
                            </span>
                          )}
                        </div>
                      )}
                      {moves}
                      {node.data.isL2 ? (
                        <p className="text-muted-foreground text-sm">
                          A layer-2 device: it was seen by its MAC address only, so there is no IP
                          traffic to count.
                        </p>
                      ) : (
                        graphEdges && (
                          <GraphNodeDetailsSection
                            node={node}
                            edges={graphEdges}
                            fileId={fileId}
                            onOpenPeer={setNestedIp}
                            onNavigate={navigateAndClose}
                          />
                        )
                      )}
                    </>
                  )}
                  {activeTab === 'identity' && canIdentify && (
                    <>
                      <HostIdentitySection
                        fileId={fileId}
                        ip={entityType === 'IP' ? entityKey : node.data.ip}
                        occupancyIdx={nodeDevice?.idx}
                        deviceKey={nodeDevice?.key}
                        fromGraphNode={!!nodeDevice}
                        onSelectDevice={(idx, key) => setDevice({ idx, key })}
                      />
                      {/* Beside, not inside: the identity's reload spinner mustn't unmount its form. */}
                      <LinkAnnouncementSection
                        fileId={fileId}
                        ip={entityType === 'IP' ? entityKey : node.data.ip}
                      />
                      <ServiceAnnouncementSection
                        fileId={fileId}
                        ip={entityType === 'IP' ? entityKey : node.data.ip}
                      />
                      <HoneypotRoleSection
                        fileId={fileId}
                        ip={entityType === 'IP' ? entityKey : node.data.ip}
                      />
                    </>
                  )}
                  {activeTab === 'history' &&
                    // Opened from a monitored network: its history across the network's captures.
                    (showSnapshotHistory ? (
                      <SnapshotHistoryTable
                        entityType={entityType}
                        entityKey={entityKey}
                        ipSnapHistory={ipSnapHistory}
                        ipHistoryLoading={ipHistoryLoading}
                        onRoleChanged={() => {
                          reloadIpHistory();
                          role.reload();
                        }}
                      />
                    ) : (
                      <GraphHistoryTab
                        entityType={entityType}
                        entityKey={entityKey}
                        fileId={fileId}
                        onNavigate={navigateAndClose}
                      />
                    ))}
                  {activeServiceTab && (
                    <ServiceLogTab fileId={fileId} ip={node.data.ip} config={activeServiceTab} />
                  )}
                  {activeTab === 'notes' && (
                    <NotesTab
                      entityLabel={entityLabel}
                      displayName={displayName}
                      noteText={note.noteText}
                      setNoteText={note.setNoteText}
                      savedNote={note.savedNote}
                      noteSaving={note.noteSaving}
                      noteDeleting={note.noteDeleting}
                      noteChanged={note.noteChanged}
                      onSave={note.save}
                      onDelete={note.remove}
                    />
                  )}
                </div>
              </section>
            </div>
          </SheetContent>
        </Sheet>
        {nested}
      </>
    );
  }

  // Every entity opens in the right-hand drawer, like the app's other side panels.
  return (
    <>
      <Sheet
        open
        onOpenChange={open => {
          if (!open) onClose();
        }}
      >
        <SheetContent
          side="right"
          aria-labelledby="entity-detail-title"
          aria-describedby={undefined}
          className="side-drawer side-drawer-wide gap-0 w-full sm:max-w-[640px]"
        >
          <SheetHeader className="border-b px-5 py-3.5">
            <SheetTitle
              id="entity-detail-title"
              className="flex flex-wrap items-center gap-2 text-base font-bold"
            >
              {displayName}
              {badge}
              {statusBadge}
            </SheetTitle>
          </SheetHeader>

          {/* Tabs — graph context adds a History tab (cross-capture role trail) and service-role tabs. */}
          <div className="px-5">
            <ul className="m-0 flex list-none gap-1 p-0 py-1" role="tablist">
              {(['details', 'notes'] as Tab[]).map(tab => (
                <li key={tab} role="presentation">
                  <button
                    type="button"
                    role="tab"
                    aria-selected={activeTab === tab}
                    className={cn(
                      'inline-flex items-center rounded-md px-3 py-1 text-sm font-medium',
                      activeTab === tab
                        ? 'bg-primary text-primary-foreground'
                        : 'text-muted-foreground hover:bg-accent hover:text-foreground'
                    )}
                    onClick={() => setActiveTab(tab)}
                  >
                    {tab === 'details' && <ChartColumnIcon className="mr-1" aria-hidden="true" />}
                    {tab === 'notes' && (
                      <>
                        <StickyNoteIcon className="mr-1" aria-hidden="true" />
                        {note.savedNote && (
                          <span
                            className={cn(
                              badgeVariants({ variant: 'default' }),
                              'bg-warning text-foreground ml-1'
                            )}
                            style={{ fontSize: '0.6rem' }}
                          >
                            1
                          </span>
                        )}
                      </>
                    )}
                    {tab.charAt(0).toUpperCase() + tab.slice(1)}
                  </button>
                </li>
              ))}
            </ul>
          </div>

          <div className="side-drawer-body flex-1 overflow-y-auto px-5 py-4">
            {/* ── DETAILS TAB ──────────────────────────────────────── */}
            {activeTab === 'details' && (
              <div>
                {(() => {
                  const ref = ndpiProtocols
                    ? findNdpiProtocol(ndpiProtocols, entityKey)
                    : undefined;
                  if (!ref) return null;
                  return (
                    <div className="mb-4 text-sm" data-testid="ndpi-protocol-about">
                      <div className="font-semibold">{ref.title}</div>
                      <p className="mb-1 text-muted-foreground">{ref.description}</p>
                      <a
                        href={protocolReferenceUrl(ref.name)}
                        target="_blank"
                        rel="noopener noreferrer"
                      >
                        In the protocol reference →
                      </a>
                    </div>
                  );
                })()}
                {/* Change-event highlight banner (Monitor snapshot / Compare diff). */}
                {changeHighlight && (
                  <div
                    className="flex items-center gap-2 rounded p-2 mb-4 text-sm"
                    style={{
                      background: changeHighlight.color + '22',
                      border: `1px solid ${changeHighlight.color}55`,
                    }}
                  >
                    <span
                      style={{
                        width: 10,
                        height: 10,
                        borderRadius: '50%',
                        background: changeHighlight.color,
                        flexShrink: 0,
                        display: 'inline-block',
                      }}
                    />
                    <span style={{ color: changeHighlight.color, fontWeight: 600 }}>
                      {changeHighlight.label}
                    </span>
                    {changeHighlight.description && (
                      <span className="text-muted-foreground">— {changeHighlight.description}</span>
                    )}
                  </div>
                )}

                {/* Multi-snapshot context: role is edited per-snapshot in the history table below,
                    so the top card is a read-only present-day summary. */}
                {showRole && (
                  <RoleSection fileId={fileId} role={role} readOnly={showSnapshotHistory} />
                )}

                {entityType === 'IP' && fileId && (
                  <>
                    <HostIdentitySection
                      fileId={fileId}
                      ip={entityKey}
                      occupancyIdx={nodeDevice?.idx}
                      deviceKey={nodeDevice?.key}
                      fromGraphNode={!!nodeDevice}
                      onSelectDevice={(idx, key) => setDevice({ idx, key })}
                    />
                    <LinkAnnouncementSection fileId={fileId} ip={entityKey} />
                    <ServiceAnnouncementSection fileId={fileId} ip={entityKey} />
                    <HoneypotRoleSection fileId={fileId} ip={entityKey} />
                  </>
                )}

                {hasFileStats && (
                  <EntityStatsSection
                    stats={stats}
                    statsLoading={statsLoading}
                    statsError={statsError}
                    onSelectPeer={setNestedIp}
                  />
                )}

                {/* Fallback for entity types without file stats and no role section */}
                {!showRole && !hasFileStats && (
                  <p className="text-muted-foreground text-sm italic">
                    No per-file stats available in this context.
                  </p>
                )}

                {onViewConversations && (
                  <div className="mt-4">
                    <button
                      className={cn(buttonVariants({ variant: 'outline', size: 'sm' }))}
                      onClick={() => {
                        onClose();
                        onViewConversations();
                      }}
                    >
                      <MessageCircleMoreIcon className="mr-1" aria-hidden="true" />
                      View Conversations
                    </button>
                  </div>
                )}

                {/* Cross-capture history, inline (the graph dialog gives it a tab of its own). */}
                {showSnapshotHistory ? (
                  <SnapshotHistoryTable
                    entityType={entityType}
                    entityKey={entityKey}
                    ipSnapHistory={ipSnapHistory}
                    ipHistoryLoading={ipHistoryLoading}
                    onRoleChanged={() => {
                      reloadIpHistory();
                      role.reload();
                    }}
                  />
                ) : (
                  <CaptureHistoryTable
                    history={history}
                    historyLoading={historyLoading}
                    historyError={historyError}
                    onClose={onClose}
                  />
                )}
              </div>
            )}

            {/* ── NOTES TAB ────────────────────────────────────────── */}
            {activeTab === 'notes' && (
              <NotesTab
                entityLabel={entityLabel}
                displayName={displayName}
                noteText={note.noteText}
                setNoteText={note.setNoteText}
                savedNote={note.savedNote}
                noteSaving={note.noteSaving}
                noteDeleting={note.noteDeleting}
                noteChanged={note.noteChanged}
                onSave={note.save}
                onDelete={note.remove}
              />
            )}
          </div>
        </SheetContent>
      </Sheet>

      {nested}
    </>
  );
}
