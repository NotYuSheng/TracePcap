import { useState, useEffect, useCallback, useRef } from 'react';
import { Button, buttonVariants } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { NativeSelect } from '@/components/ui/native-select';
import { PermissionLock } from '@components/common/PermissionLock';
import { usePermission } from '@/features/me/useMe';
import { useOutletContext, useSearchParams } from 'react-router-dom';
import type { AnalysisData, Conversation, HostClassification } from '@/types';
import type {
  AttackOption,
  ConversationFacetCounts,
  SortField,
} from '@/features/conversation/types';
import { useConversationFilters } from '@/features/conversation/hooks/useConversationFilters';
import { conversationService } from '@/features/conversation/services/conversationService';
import { clusterApi } from '@/features/cluster/services/clusterApi';
import { ConversationListCompact } from '@components/conversation/ConversationListCompact';
import './ConversationPage.css';
import { ConversationDetail } from '@components/conversation/ConversationDetail';
import { ConversationTracerModal } from '@components/conversation/ConversationTracer/ConversationTracerModal';
import { ConversationFilterPanel } from '@components/conversation/ConversationFilterPanel';
import { LoadingSpinner } from '@components/common/LoadingSpinner';
import { ErrorMessage } from '@components/common/ErrorMessage';
import { Pagination } from '@components/common/Pagination';
import { formatIpPort } from '@/utils/formatters';
import { AnonymisedExportDrawer } from '@components/conversation/AnonymisedExportDrawer/AnonymisedExportDrawer';
import { cn } from '@/lib/utils';
import { CirclePlayIcon, DownloadIcon, VenetianMaskIcon } from 'lucide-react';

/** Produces a consistent export filename: tracepcap_<base>[_<ipSuffix>]_<timestamp>.<ext> */
function makeExportFilename(base: string, ext: string, ipSuffix?: string): string {
  const ts = new Date().toISOString().slice(0, 19).replace('T', '_').replace(/:/g, '-');
  return ipSuffix ? `tracepcap_${base}_${ipSuffix}_${ts}.${ext}` : `tracepcap_${base}_${ts}.${ext}`;
}

interface AnalysisOutletContext {
  data: AnalysisData;
  fileId: string;
}

export const ConversationPage = () => {
  const { fileId, data } = useOutletContext<AnalysisOutletContext>();
  const [searchParams, setSearchParams] = useSearchParams();
  const { filters, activeFilterCount, setFilters, clearAll } = useConversationFilters();

  const [conversations, setConversations] = useState<Conversation[]>([]);
  const exportPackets = usePermission('EXPORT_PACKETS');
  const [selectedConversation, setSelectedConversation] = useState<Conversation | null>(null);
  const [selectedIndex, setSelectedIndex] = useState<number>(-1);
  const [showAnonymised, setShowAnonymised] = useState(false);
  const [detailLoading, setDetailLoading] = useState(false);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [totalItems, setTotalItems] = useState(0);
  const [totalPages, setTotalPages] = useState(0);
  const [fileTypeOptions, setFileTypeOptions] = useState<string[]>([]);
  const [riskTypeOptions, setRiskTypeOptions] = useState<string[]>([]);
  const [customSignatureOptions, setCustomSignatureOptions] = useState<string[]>([]);
  const [suricataAlertOptions, setSuricataAlertOptions] = useState<string[]>([]);
  const [attackOptions, setAttackOptions] = useState<AttackOption[]>([]);
  const [countryOptions, setCountryOptions] = useState<string[]>([]);
  const paneRef = useRef<HTMLElement>(null);
  const [facetCounts, setFacetCounts] = useState<ConversationFacetCounts | null>(null);
  const [signatureSeverities, setSignatureSeverities] = useState<Record<string, string>>({});
  const [signatureScopes, setSignatureScopes] = useState<Record<string, string>>({});
  const [hostClassMap, setHostClassMap] = useState<Map<string, HostClassification>>(new Map());
  const [tracerConversationId, setTracerConversationId] = useState<string | null>(null);
  const [highlightPacket, setHighlightPacket] = useState<number | null>(null);

  // Fetch available file types and risk types once per file
  useEffect(() => {
    if (!fileId) return;
    conversationService.getFileTypes(fileId).then(setFileTypeOptions).catch(console.error);
    conversationService.getRiskTypes(fileId).then(setRiskTypeOptions).catch(console.error);
    conversationService
      .getCustomSignatures(fileId, filters.networkId)
      .then(setCustomSignatureOptions)
      .catch(console.error);
    // Clear first so stale options from the previous file aren't shown while/if the fetch fails.
    setSuricataAlertOptions([]);
    conversationService
      .getSuricataAlerts(fileId)
      .then(setSuricataAlertOptions)
      .catch(err => {
        console.error(err);
        setSuricataAlertOptions([]);
      });
    setAttackOptions([]);
    conversationService
      .getAttackOptions(fileId)
      .then(setAttackOptions)
      .catch(() => setAttackOptions([]));
    conversationService
      .getSignatureRules(fileId, filters.networkId)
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
    conversationService
      .getHostClassifications(fileId)
      .then(list => setHostClassMap(new Map(list.map(c => [c.ip, c]))))
      .catch(console.error);
    conversationService.getCountries(fileId).then(setCountryOptions).catch(console.error);
    conversationService.getFacetCounts(fileId).then(setFacetCounts).catch(console.error);
  }, [fileId, filters.networkId]);

  // One-shot migration of legacy URL params from NodeDetails and Overview navigation
  useEffect(() => {
    const srcIp = searchParams.get('srcIp');
    const peerIp = searchParams.get('peerIp');
    const app = searchParams.get('app');
    if (srcIp || peerIp || app) {
      const next = new URLSearchParams(searchParams);
      if (srcIp || peerIp) {
        next.set('ip', srcIp ?? peerIp ?? '');
        next.delete('srcIp');
        next.delete('peerIp');
      }
      if (app) {
        next.set('apps', app);
        next.delete('app');
      }
      setSearchParams(next, { replace: true });
    }
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // Auto-open conversation modal when navigated here with ?highlight=<conversationId>
  // (e.g. from the "View conversation" link on the Extracted Files page)
  useEffect(() => {
    const highlightId = searchParams.get('highlight');
    if (!highlightId) return;
    const next = new URLSearchParams(searchParams);
    next.delete('highlight');
    setSearchParams(next, { replace: true });
    setDetailLoading(true);
    conversationService
      .getConversationDetail(highlightId, filters.networkId)
      .then(conv => {
        setSelectedConversation(conv);
        setSelectedIndex(-1);
      })
      .catch(err => console.error('Failed to load highlighted conversation:', err))
      .finally(() => setDetailLoading(false));
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // Auto-open the conversation containing a specific packet when navigated with ?packet=<frameNumber>
  // (e.g. from a "view packet" link in the DNS / HTTP service tabs), then highlight that packet.
  useEffect(() => {
    const packetParam = searchParams.get('packet');
    if (!packetParam) return;
    const frame = Number(packetParam);
    const next = new URLSearchParams(searchParams);
    next.delete('packet');
    setSearchParams(next, { replace: true });
    if (!Number.isSafeInteger(frame) || frame <= 0) return;
    setDetailLoading(true);
    clusterApi
      .getPacketLocation(fileId, frame)
      .then(loc => {
        if (!loc) return undefined;
        return conversationService
          .getConversationDetail(loc.conversationId, filters.networkId)
          .then(conv => {
            setSelectedConversation(conv);
            setSelectedIndex(-1);
            setHighlightPacket(frame);
          });
      })
      .catch(err => console.error('Failed to open packet:', err))
      .finally(() => setDetailLoading(false));
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  // Fetch conversations whenever filters change
  useEffect(() => {
    if (!fileId) return;
    let cancelled = false;
    setLoading(true);
    setError(null);
    conversationService
      .getConversations(fileId, filters)
      .then(r => {
        if (cancelled) return;
        setConversations(r.data);
        setTotalItems(r.total);
        setTotalPages(r.totalPages);
      })
      .catch(e => {
        if (cancelled) return;
        setError(e instanceof Error ? e.message : 'Failed to load conversations');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [fileId, filters]);

  const openConversation = useCallback(
    async (conversation: Conversation, index: number) => {
      setSelectedIndex(index);
      setDetailLoading(true);
      try {
        if (conversation.packets && conversation.packets.length > 0) {
          setSelectedConversation(conversation);
        } else {
          const full = await conversationService.getConversationDetail(
            conversation.id,
            filters.networkId
          );
          setSelectedConversation(full);
        }
      } catch (err) {
        console.error('Failed to load conversation details:', err);
        setSelectedConversation(conversation);
      } finally {
        setDetailLoading(false);
      }
    },
    [filters.networkId]
  );

  // List and detail: something is always shown. Pick the first conversation when nothing (or a
  // conversation no longer on this page) is selected, and keep the selected row in view.
  useEffect(() => {
    if (conversations.length === 0) return;
    if (!selectedConversation || !conversations.some(c => c.id === selectedConversation.id)) {
      if (selectedIndex === -1 && selectedConversation) return; // a deep link, kept as is
      openConversation(conversations[0], 0);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [conversations]);
  useEffect(() => {
    if (!selectedConversation) return;
    // Scroll the list's own box only: scrollIntoView would move the page too, and on a phone
    // pull it back up from the detail just scrolled to (#348).
    const row = document.querySelector<HTMLElement>(
      `[data-conversation-id="${selectedConversation.id}"]`
    );
    const box = row?.closest<HTMLElement>('.conv-list-scroll');
    if (!row || !box) return;
    const r = row.getBoundingClientRect();
    const b = box.getBoundingClientRect();
    if (r.top < b.top) box.scrollTop -= b.top - r.top;
    else if (r.bottom > b.bottom) box.scrollTop += r.bottom - b.bottom;
  }, [selectedConversation]);

  const exportConversationCsv = useCallback((conversation: Conversation) => {
    const hexToAscii = (hex: string) => {
      if (!hex) return '';
      let out = '';
      for (let i = 0; i < hex.length; i += 2) {
        const byte = parseInt(hex.slice(i, i + 2), 16);
        out += byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : '.';
      }
      return out;
    };
    const esc = (v: unknown) => {
      const s = v == null ? '' : String(v);
      return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
    };
    const rows: string[] = [];
    // Summary header + row
    rows.push(
      'srcIp,srcPort,dstIp,dstPort,protocol,appName,category,hostname,packetCount,totalBytes,startTime,endTime,flowRisks,customSignatures'
    );
    rows.push(
      [
        esc(conversation.endpoints[0].ip),
        esc(conversation.endpoints[0].port),
        esc(conversation.endpoints[1].ip),
        esc(conversation.endpoints[1].port),
        esc(conversation.protocol.name),
        esc(conversation.appName),
        esc(conversation.category),
        esc(conversation.hostname),
        esc(conversation.packetCount),
        esc(conversation.totalBytes),
        esc(conversation.startTime),
        esc(conversation.endTime),
        esc((conversation.flowRisks ?? []).join('; ')),
        esc((conversation.customSignatures ?? []).join('; ')),
      ].join(',')
    );
    // Packets
    if (conversation.packets && conversation.packets.length > 0) {
      rows.push('');
      rows.push(
        'packetNumber,timestamp,srcIp,srcPort,dstIp,dstPort,protocol,size,info,hexPayload,asciiPayload'
      );
      conversation.packets.forEach((p, i) => {
        rows.push(
          [
            esc(i + 1),
            esc(p.timestamp),
            esc(p.source.ip),
            esc(p.source.port),
            esc(p.destination.ip),
            esc(p.destination.port),
            esc(p.protocol.name),
            esc(p.size),
            esc(p.info),
            esc(p.payload),
            esc(hexToAscii(p.payload)),
          ].join(',')
        );
      });
    }
    const blob = new Blob([rows.join('\n')], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    const base = (data.fileName ?? 'conversations').replace(/\.[^.]+$/, '');
    const src = conversation.endpoints[0].ip.replace(/[^a-zA-Z0-9.]/g, '_');
    const dst = conversation.endpoints[1].ip.replace(/[^a-zA-Z0-9.]/g, '_');
    a.download = makeExportFilename(base, 'csv', `${src}-${dst}`);
    a.href = url;
    a.click();
    URL.revokeObjectURL(url);
  }, []);

  const handlePrev = useCallback(() => {
    if (selectedIndex > 0) openConversation(conversations[selectedIndex - 1], selectedIndex - 1);
  }, [selectedIndex, conversations, openConversation]);

  const handleNext = useCallback(() => {
    if (selectedIndex < conversations.length - 1)
      openConversation(conversations[selectedIndex + 1], selectedIndex + 1);
  }, [selectedIndex, conversations, openConversation]);

  // Escape is deliberately absent: the dialog already closes itself through `onOpenChange`, and a
  // second handler here would also fire for a layer stacked above it (the tracer overlay, a host
  // detail panel) and close the conversation out from under it (#535).
  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if (!selectedConversation) return;
      const t = e.target as HTMLElement | null;
      if (
        t &&
        (t.tagName === 'INPUT' ||
          t.tagName === 'TEXTAREA' ||
          t.tagName === 'SELECT' ||
          t.isContentEditable)
      )
        return;
      const back = e.key === 'ArrowLeft' || e.key === 'ArrowUp';
      const fwd = e.key === 'ArrowRight' || e.key === 'ArrowDown';
      if (back || fwd) e.preventDefault();
      if (back) handlePrev();
      if (fwd) handleNext();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [selectedConversation, handlePrev, handleNext]);

  // Filter options from the already-loaded analysis summary
  const protocolOptions = (data.protocolDistribution ?? []).map(p => ({
    protocol: p.protocol,
    count: p.count,
  }));
  const appOptions = (data.detectedApplications ?? []).map(a => ({ name: a.name }));
  const categoryOptions = (data.categoryDistribution ?? []).map(c => ({ category: c.category }));
  const presentDeviceTypes = [
    ...new Set(
      Array.from(hostClassMap.values())
        .map(h => h.deviceType)
        .filter(Boolean)
    ),
  ];

  // CSV export URL
  const exportUrl = conversationService.getExportUrl(fileId, filters);
  const pcapExportUrl = conversationService.getPcapExportUrl(fileId, filters);
  const exportBase = (data.fileName ?? 'conversations').replace(/\.[^.]+$/, '');
  const exportFilename = makeExportFilename(exportBase, 'csv');
  const pcapExportFilename = makeExportFilename(exportBase, 'pcap');

  const modalTitle = selectedConversation
    ? `${formatIpPort(selectedConversation.endpoints[0].ip, selectedConversation.endpoints[0].port)} ↔ ${formatIpPort(selectedConversation.endpoints[1].ip, selectedConversation.endpoints[1].port)}`
    : '';

  if (error) return <ErrorMessage title="Failed to Load Conversations" message={error} />;

  return (
    <div className="conversation-page">
      <div className="grid grid-cols-12 gap-x-6 mb-4">
        <div className="col-span-12">
          <div className="flex flex-wrap justify-between items-center gap-2 mb-4">
            <h4 className="mb-0">
              Network Conversations
              <span className="text-muted-foreground text-base font-normal ml-2">
                ({totalItems.toLocaleString()})
              </span>
            </h4>
            <div className="flex flex-wrap gap-2 items-center">
              {exportPackets.allowed ? (
                <>
                  <a
                    href={exportUrl}
                    download={exportFilename}
                    className={cn(buttonVariants({ variant: 'outline', size: 'sm' }))}
                    role="button"
                    aria-label="Export the filtered conversations as CSV"
                  >
                    <DownloadIcon className="mr-1" aria-hidden="true" />
                    Export CSV
                  </a>
                  <a
                    href={pcapExportUrl}
                    download={pcapExportFilename}
                    className={cn(buttonVariants({ variant: 'outline', size: 'sm' }))}
                    role="button"
                    aria-label="Export the filtered conversations as PCAP"
                  >
                    <DownloadIcon className="mr-1" aria-hidden="true" />
                    Export PCAP
                  </a>
                  <Button variant="outline" size="sm" onClick={() => setShowAnonymised(true)}>
                    <VenetianMaskIcon aria-hidden="true" className="mr-1" />
                    Anonymised…
                  </Button>
                </>
              ) : (
                <>
                  <Button variant="outline" size="sm" disabled>
                    <DownloadIcon className="mr-1" aria-hidden="true" />
                    Export CSV
                  </Button>
                  <Button variant="outline" size="sm" disabled>
                    <DownloadIcon className="mr-1" aria-hidden="true" />
                    Export PCAP
                  </Button>
                  <PermissionLock action="EXPORT_PACKETS" />
                </>
              )}
            </div>
          </div>

          <ConversationFilterPanel
            filters={filters}
            onFiltersChange={setFilters}
            onClearAll={clearAll}
            protocols={protocolOptions}
            l7Protocols={data.detectedL7Protocols ?? []}
            apps={appOptions}
            categories={categoryOptions}
            fileTypes={fileTypeOptions}
            riskTypes={riskTypeOptions}
            customSignatureOptions={customSignatureOptions}
            suricataAlertOptions={suricataAlertOptions}
            attackOptions={attackOptions}
            signatureSeverities={signatureSeverities}
            signatureScopes={signatureScopes}
            countryOptions={countryOptions}
            presentDeviceTypes={presentDeviceTypes}
            activeFilterCount={activeFilterCount}
            matchCount={totalItems}
            facetCounts={facetCounts}
          />
        </div>
      </div>

      <div className="conv-split">
        <section className="conv-list-card" aria-label="Conversation list">
          <div className="conv-list-head">
            <Label htmlFor="conv-sort" className="mb-0 text-sm text-muted-foreground">
              Sort
            </Label>
            <NativeSelect
              id="conv-sort"
              size="sm"
              className="conv-sort"
              value={`${filters.sortBy}:${filters.sortDir}`}
              onChange={e => {
                const [sortBy, sortDir] = e.target.value.split(':') as [SortField, 'asc' | 'desc'];
                setFilters({ sortBy, sortDir, page: 1 });
              }}
            >
              <option value=":asc">In capture order</option>
              <option value="startTime:desc">Newest first</option>
              <option value="bytes:desc">Most bytes</option>
              {/* Which way (#427): a big upload is possible exfiltration, a big download isn't. */}
              <option value="bytesSrcToDst:desc">Most sent by the source</option>
              <option value="bytesDstToSrc:desc">Most sent by the destination</option>
              <option value="packets:desc">Most packets</option>
              <option value="duration:desc">Longest</option>
              <option value="srcIp:asc">Source address</option>
              <option value="dstIp:asc">Destination address</option>
            </NativeSelect>
          </div>
          <div
            className="conv-list-scroll overflow-y-auto flex-1 min-h-0 [transition:opacity_0.15s]"
            style={{ opacity: loading ? 0.4 : 1 }}
          >
            {loading && conversations.length === 0 && (
              <LoadingSpinner size="medium" message="Loading conversations..." />
            )}
            {!loading && conversations.length === 0 && (
              <p className="text-muted-foreground text-sm p-4 mb-0">
                No conversations match these filters.
              </p>
            )}
            <ConversationListCompact
              conversations={conversations}
              selectedId={selectedConversation?.id ?? null}
              onSelect={(c, i) => {
                openConversation(c, i);
                // Stacked (narrow screens), the detail is below the list: bring it up (#348).
                if (window.matchMedia('(max-width: 991.98px)').matches) {
                  requestAnimationFrame(() =>
                    paneRef.current?.scrollIntoView({ block: 'start' })
                  );
                }
              }}
            />
          </div>
          {totalPages > 1 && (
            <div className="conv-list-foot border-t border-t-(--tp-border) py-1.5 px-2.5 text-[0.8rem]">
              <Pagination
                currentPage={filters.page}
                totalPages={totalPages}
                onPageChange={page => setFilters({ page })}
                pageSize={filters.pageSize}
                totalItems={totalItems}
                showPageSizeSelector
                onPageSizeChange={pageSize => setFilters({ pageSize, page: 1 })}
              />
            </div>
          )}
        </section>
        <section className="conv-pane" aria-label="Conversation detail" ref={paneRef}>
          {selectedConversation ? (
            <>
              <div className="conv-pane-head flex items-center flex-wrap gap-y-2 gap-x-3 py-3 px-4 border-b border-b-(--tp-border)">
                <h2 className="conv-pane-title">{modalTitle}</h2>
                <div className="conv-pane-actions">
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="ml-2"
                    onClick={() =>
                      selectedConversation && setTracerConversationId(selectedConversation.id)
                    }
                    title="Step through packets with AI explanations"
                  >
                    <CirclePlayIcon className="mr-1" aria-hidden="true" />
                    Trace
                  </Button>
                  <Button
                    variant="outline"
                    type="button"
                    size="sm"
                    className="ml-2"
                    onClick={() =>
                      selectedConversation && exportConversationCsv(selectedConversation)
                    }
                    title="Export this conversation as CSV"
                  >
                    <DownloadIcon className="mr-1" aria-hidden="true" />
                    CSV
                  </Button>
                  {selectedConversation && (
                    <a
                      href={conversationService.getConversationPcapExportUrl(
                        selectedConversation.id
                      )}
                      download={makeExportFilename(
                        exportBase,
                        'pcap',
                        `${selectedConversation.endpoints[0].ip.replace(/[^a-zA-Z0-9.]/g, '_')}-${selectedConversation.endpoints[1].ip.replace(/[^a-zA-Z0-9.]/g, '_')}`
                      )}
                      className={cn(buttonVariants({ variant: 'outline', size: 'sm' }), 'ml-2')}
                      title="Export this conversation as PCAP"
                    >
                      <DownloadIcon className="mr-1" aria-hidden="true" />
                      PCAP
                    </a>
                  )}
                </div>
              </div>
              <div className="conv-pane-body p-4">
                {detailLoading ? (
                  <LoadingSpinner size="medium" message="Loading conversation..." />
                ) : (
                  selectedConversation && (
                    <ConversationDetail
                      conversation={selectedConversation}
                      signatureSeverities={signatureSeverities}
                      signatureScopes={signatureScopes}
                      hostClassMap={hostClassMap}
                      fileId={fileId}
                      highlightPacketNumber={highlightPacket}
                      bare
                    />
                  )
                )}
              </div>
            </>
          ) : (
            <p className="text-muted-foreground text-sm p-6 mb-0">
              Pick a conversation on the left to see it here.
            </p>
          )}
        </section>
      </div>

      {/* Conversation Tracer modal */}
      {tracerConversationId && (
        <ConversationTracerModal
          conversationId={tracerConversationId}
          onClose={() => setTracerConversationId(null)}
        />
      )}
      <AnonymisedExportDrawer
        fileId={fileId}
        show={showAnonymised}
        onHide={() => setShowAnonymised(false)}
        filterQuery={conversationService.getFilterQuery({ ...filters, sortBy: '', sortDir: 'asc' })}
        shownCount={totalItems}
      />
    </div>
  );
};
