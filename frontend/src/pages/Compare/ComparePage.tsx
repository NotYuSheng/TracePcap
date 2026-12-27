import { displayTimeZone } from '@/utils/formatters/time';
import type { GraphLayoutType } from '@/features/network/types';
import { FullscreenToggle } from '@components/common/FullscreenToggle';
import { Spinner } from '@components/common/Spinner/Spinner';
import { useState, useMemo, useRef, useEffect } from 'react';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Card, CardContent, CardHeader } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import { PermissionLock } from '@components/common/PermissionLock';
import { usePermission } from '@/features/me/useMe';
import { Alert } from '@components/common/Alert';
import { DEFAULT_DIAGRAM_NODES, NODE_LIMIT_PRESETS } from '@/features/network/hooks/useNetworkData';
import { useSearchParams, useNavigate, Link } from 'react-router-dom';
import type { GraphNode } from '@/features/network/types';
import { useCompareData } from '@/features/network/hooks/useCompareData';
import { NetworkGraph } from '@components/network/NetworkGraph';
import { NetworkControls } from '@components/network/NetworkControls';
import { EntityDetailModal, graphNodeEntity } from '@components/common/EntityDetailModal';
import { LoadingSpinner } from '@components/common/LoadingSpinner';
import { ErrorMessage } from '@components/common/ErrorMessage';
import { apiClient } from '@/services/api/client';
import { API_ENDPOINTS } from '@/services/api/endpoints';
import { toggleSet } from '@/features/network/constants';
import {
  edgeMatchesLegendKey,
  applyNetworkFilters,
} from '@/features/network/services/networkService';
import { nodeIdentityKey } from '@/utils/deviceType';
import { formatBytes } from '@/utils/formatters';
import { captureNetworkDiagrams } from '@/features/report/captureNetworkDiagrams';
import { ArrowLeftIcon, FileCodeIcon, FileTextIcon, LayersIcon, WorkflowIcon } from 'lucide-react';
import { Icon } from '@components/common/Icon';

// Distinct colours for up to ~8 files; cycles if more.
const SOURCE_COLORS = [
  '#0d6efd', // blue
  '#6c757d', // grey
  '#198754', // green
  '#dc3545', // red
  '#fd7e14', // orange
  '#6f42c1', // purple
  '#0dcaf0', // cyan
  '#ffc107', // yellow
];

// ── Component ────────────────────────────────────────────────────────────────

export const ComparePage = () => {
  const [searchParams] = useSearchParams();
  const navigate = useNavigate();

  const fileIds = useMemo(() => {
    const raw = searchParams.get('files') ?? '';
    return raw.split(',').filter(Boolean);
  }, [searchParams]);

  // Redirect if fewer than 2 files
  useEffect(() => {
    if (fileIds.length < 2) navigate('/', { replace: true });
  }, [fileIds, navigate]);

  // Resolve file names from the file list before kicking off the compare fetch.
  // We hold off passing labels to useCompareData until names are resolved so that
  // the sources tags on nodes/edges match what the toggle buttons display.
  const [fileNames, setFileNames] = useState<string[] | null>(null);
  const report = usePermission('DOWNLOAD_REPORT');

  useEffect(() => {
    if (fileIds.length < 2) return;
    Promise.all(
      fileIds.map((id, i) =>
        apiClient
          .get(API_ENDPOINTS.FILE_METADATA(id))
          .then(res => res.data.fileName as string)
          .catch(() => `File ${i + 1}`)
      )
    ).then(setFileNames);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [fileIds.join(',')]);

  const [nodeLimit, setNodeLimit] = useState(DEFAULT_DIAGRAM_NODES);
  const [customInput, setCustomInput] = useState('');

  const {
    mergedNodes,
    mergedEdges,
    totalNodes,
    hiddenNodes,
    perFileStats,
    labels,
    loading,
    error,
  } = useCompareData(fileIds, fileNames ?? [], nodeLimit);

  // ── Hidden sources toggle ────────────────────────────────────────────────
  const [hiddenSources, setHiddenSources] = useState<Set<string>>(new Set());

  const toggleSource = (label: string) =>
    setHiddenSources(prev => {
      const next = new Set(prev);
      next.has(label) ? next.delete(label) : next.add(label);
      return next;
    });

  // ── Filter state (mirrors NetworkDiagramPage) ────────────────────────────
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);
  const [activeLegendProtocols, setActiveLegendProtocols] = useState<string[]>([]);
  const [activeNodeFilters, setActiveNodeFilters] = useState<string[]>([]);
  const [ipFilter, setIpFilter] = useState('');
  const [portFilter, setPortFilter] = useState('');
  const [activeAppFilters, setActiveAppFilters] = useState<string[]>([]);
  const [activeL7Protocols, setActiveL7Protocols] = useState<string[]>([]);
  const [activeCategories, setActiveCategories] = useState<string[]>([]);
  const [activeRiskTypes, setActiveRiskTypes] = useState<string[]>([]);
  const [activeCustomSigs, setActiveCustomSigs] = useState<string[]>([]);
  const [activeFileTypes, setActiveFileTypes] = useState<string[]>([]);
  const [activeCountries, setActiveCountries] = useState<string[]>([]);
  const [hasRisksOnly, setHasRisksOnly] = useState(false);

  const toggleLegendProtocol = toggleSet(setActiveLegendProtocols);
  const toggleNodeFilter = toggleSet(setActiveNodeFilters);
  const toggleAppFilter = toggleSet(setActiveAppFilters);
  const toggleL7Protocol = toggleSet(setActiveL7Protocols);
  const toggleCategory = toggleSet(setActiveCategories);
  const toggleRiskType = toggleSet(setActiveRiskTypes);
  const toggleCustomSig = toggleSet(setActiveCustomSigs);
  const toggleFileType = toggleSet(setActiveFileTypes);
  const toggleCountry = toggleSet(setActiveCountries);

  const clearAllFilters = () => {
    setActiveLegendProtocols([]);
    setActiveNodeFilters([]);
    setIpFilter('');
    setPortFilter('');
    setActiveAppFilters([]);
    setActiveL7Protocols([]);
    setActiveCategories([]);
    setActiveRiskTypes([]);
    setActiveCustomSigs([]);
    setActiveFileTypes([]);
    setActiveCountries([]);
    setHasRisksOnly(false);
  };

  const [layoutType, setLayoutType] = useState<GraphLayoutType>('circular');

  const graphCardRef = useRef<HTMLDivElement>(null);
  const [isFullscreen, setIsFullscreen] = useState(false);
  const [fullscreenHint, setFullscreenHint] = useState(0);

  const [reportLoading, setReportLoading] = useState(false);
  const [reportError, setReportError] = useState<string | null>(null);
  const [reportStep, setReportStep] = useState<string | null>(null);

  useEffect(() => {
    const onFsChange = () => setIsFullscreen(!!document.fullscreenElement);
    document.addEventListener('fullscreenchange', onFsChange);
    return () => document.removeEventListener('fullscreenchange', onFsChange);
  }, []);

  const toggleFullscreen = () => {
    if (!document.fullscreenElement) graphCardRef.current?.requestFullscreen();
    else document.exitFullscreen();
  };

  // ── "Present" sets ───────────────────────────────────────────────────────

  const presentIdentities = useMemo(() => {
    const ids = new Set<string>();
    mergedNodes.forEach(n => ids.add(nodeIdentityKey(n.data)));
    return ids;
  }, [mergedNodes]);

  const presentEdgeLegendKeys = useMemo(() => {
    const keys = new Set<string>();
    mergedEdges.forEach(edge => {
      const proto = edge.data.protocol.toUpperCase();
      const app = (edge.data.appName ?? '').toUpperCase();
      ['HTTP', 'HTTPS', 'DNS', 'TCP', 'UDP', 'ICMP', 'ARP', 'STP', 'LLDP', 'CDP', 'EAPOL'].forEach(
        key => {
          if (edgeMatchesLegendKey(proto, app, key)) keys.add(key);
        }
      );
    });
    return keys;
  }, [mergedEdges]);

  const presentAppNames = useMemo(() => {
    const names = new Set<string>();
    mergedEdges.forEach(e => {
      if (e.data.appName) names.add(e.data.appName);
    });
    return [...names].sort();
  }, [mergedEdges]);

  const presentL7Protocols = useMemo(() => {
    const vals = new Set<string>();
    mergedEdges.forEach(e => {
      if (e.data.l7Protocol) vals.add(e.data.l7Protocol);
    });
    return [...vals].sort();
  }, [mergedEdges]);

  const presentCategories = useMemo(() => {
    const vals = new Set<string>();
    mergedEdges.forEach(e => {
      if (e.data.category) vals.add(e.data.category);
    });
    return [...vals].sort();
  }, [mergedEdges]);

  const presentRiskTypes = useMemo(() => {
    const vals = new Set<string>();
    mergedEdges.forEach(e => e.data.flowRisks?.forEach(r => vals.add(r)));
    return [...vals].sort();
  }, [mergedEdges]);

  const presentCustomSigs = useMemo(() => {
    const vals = new Set<string>();
    mergedEdges.forEach(e => e.data.customSignatures?.forEach(s => vals.add(s)));
    return [...vals].sort();
  }, [mergedEdges]);

  const presentFileTypes = useMemo(() => {
    const vals = new Set<string>();
    mergedEdges.forEach(e => e.data.detectedFileTypes?.forEach(f => vals.add(f)));
    return [...vals].sort();
  }, [mergedEdges]);

  const presentCountries = useMemo(() => {
    const map = new Map<string, string>();
    mergedEdges.forEach(e => {
      if (e.data.srcCountry) map.set(e.data.srcCountry, e.data.srcCountry);
      if (e.data.dstCountry) map.set(e.data.dstCountry, e.data.dstCountry);
    });
    return [...map.keys()].sort();
  }, [mergedEdges]);

  // ── Filter logic ─────────────────────────────────────────────────────────

  const { filteredNodes, filteredEdges } = useMemo(() => {
    // Source (file) filter — hide edges belonging only to a hidden source (compare-specific)
    const sourceFilteredEdges =
      hiddenSources.size > 0
        ? mergedEdges.filter(e => {
            const sources = e.data.sources;
            if (!sources) return true;
            return sources.some(s => !hiddenSources.has(s));
          })
        : mergedEdges;

    return applyNetworkFilters(mergedNodes, sourceFilteredEdges, {
      hasRisksOnly,
      activeLegendProtocols,
      activeAppFilters,
      activeL7Protocols,
      activeCategories,
      activeRiskTypes,
      activeCustomSigs,
      activeFileTypes,
      activeCountries,
      activeNodeFilters,
      portFilter,
      ipFilter,
    });
  }, [
    mergedNodes,
    mergedEdges,
    hiddenSources,
    activeLegendProtocols,
    activeNodeFilters,
    activeAppFilters,
    activeL7Protocols,
    activeCategories,
    activeRiskTypes,
    activeCustomSigs,
    activeFileTypes,
    activeCountries,
    hasRisksOnly,
    ipFilter,
    portFilter,
  ]);

  const activeFilterCount =
    activeLegendProtocols.length +
    activeNodeFilters.length +
    activeAppFilters.length +
    activeL7Protocols.length +
    activeCategories.length +
    activeRiskTypes.length +
    activeCustomSigs.length +
    activeFileTypes.length +
    activeCountries.length +
    (ipFilter ? 1 : 0) +
    (portFilter ? 1 : 0) +
    (hasRisksOnly ? 1 : 0);

  // ── Download report ───────────────────────────────────────────────────────

  const handleDownloadReport = async () => {
    setReportLoading(true);
    setReportError(null);
    setReportStep('Rendering network diagrams…');
    try {
      const images = await captureNetworkDiagrams(filteredNodes, filteredEdges);

      setReportStep('Building PDF…');

      // Build active filter labels
      const activeFilterLabels: string[] = [];
      if (ipFilter) activeFilterLabels.push(`IP: ${ipFilter}`);
      if (portFilter) activeFilterLabels.push(`Port: ${portFilter}`);
      if (hasRisksOnly) activeFilterLabels.push('Has Risks: Yes');
      if (activeLegendProtocols.length > 0)
        activeFilterLabels.push(`Protocol: ${activeLegendProtocols.join(', ')}`);
      if (activeAppFilters.length > 0)
        activeFilterLabels.push(`App: ${activeAppFilters.join(', ')}`);
      if (activeL7Protocols.length > 0)
        activeFilterLabels.push(`L7: ${activeL7Protocols.join(', ')}`);
      if (activeCategories.length > 0)
        activeFilterLabels.push(`Category: ${activeCategories.join(', ')}`);
      if (activeRiskTypes.length > 0)
        activeFilterLabels.push(`Risk type: ${activeRiskTypes.join(', ')}`);
      if (hiddenSources.size > 0)
        activeFilterLabels.push(`Hidden sources: ${[...hiddenSources].join(', ')}`);

      let nodeLimitNote: string | null = null;
      if (hiddenNodes > 0) {
        nodeLimitNote = `Showing the ${nodeLimit} most significant nodes (${hiddenNodes} hidden). Ranked by traffic volume, risk signals, and connectivity.`;
      }

      const response = await apiClient.post(
        API_ENDPOINTS.COMPARE_REPORT_DOWNLOAD,
        {
          fileIds,
          fileLabels: labels,
          forceDirectedImage: images.forceDirected,
          hierarchicalImage: images.hierarchical,
          activeFilters: activeFilterLabels,
          nodeLimitNote,
          timeZone: displayTimeZone(),
        },
        { responseType: 'blob' }
      );

      const url = URL.createObjectURL(response.data);
      const a = document.createElement('a');
      a.href = url;
      const joined = fileIds.join('-');
      const safeIds = joined.length > 180 ? `${fileIds[0]}-and-${fileIds.length - 1}-more` : joined;
      a.download = `tracepcap-compare-report-${safeIds}.pdf`;
      a.click();
      URL.revokeObjectURL(url);
    } catch (err) {
      console.error('[ComparePage] Report download failed:', err);
      setReportError('Failed to generate report. Please try again.');
    } finally {
      setReportLoading(false);
      setReportStep(null);
    }
  };

  // ── Render ────────────────────────────────────────────────────────────────

  if (fileNames === null || loading) {
    return <LoadingSpinner size="large" message="Building comparison topology…" fullPage />;
  }

  if (error) {
    return <ErrorMessage title="Failed to Load Comparison Data" message={error} />;
  }

  const primaryLabel = labels[0] ?? '';

  return (
    <div className="network-diagram-page">
      {reportStep && (
        <div
          style={{
            position: 'fixed',
            inset: 0,
            zIndex: 10001,
            background: 'rgba(0,0,0,0.55)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
          }}
        >
          <Card className="shadow-lg p-6 text-center" style={{ minWidth: 320 }}>
            <Spinner animation="border" className="text-primary mb-4" />
            <h6 className="mb-1">Generating Report</h6>
            <p className="text-muted-foreground text-sm mb-0">{reportStep}</p>
            <p className="text-muted-foreground text-sm mt-1">This may take up to 60 seconds.</p>
          </Card>
        </div>
      )}

      {/* Back link + header */}
      <div className="flex items-center gap-4 mb-4">
        <Link to="/" className="text-muted-foreground no-underline text-sm">
          <ArrowLeftIcon className="mr-1" aria-hidden="true" />
          Back
        </Link>
        <h4 className="mb-0 grow">
          <WorkflowIcon className="mr-2" aria-hidden="true" />
          Compare Topology
        </h4>
        <div className="flex flex-col items-end gap-1">
          <Button
            variant="outline"
            size="sm"
            onClick={handleDownloadReport}
            disabled={reportLoading || !report.allowed}
          >
            {reportLoading ? (
              <>
                <Spinner animation="border" size="sm" className="mr-2" />
                Generating report…
              </>
            ) : (
              <>
                <FileTextIcon className="mr-2" aria-hidden="true" />
                Download Report
              </>
            )}
          </Button>
          <PermissionLock action="DOWNLOAD_REPORT" />
          {reportError && <small className="text-destructive">{reportError}</small>}
        </div>
      </div>

      {/* File labels row */}
      <div className="flex items-center gap-2 mb-4 flex-wrap">
        {labels.map((label, i) => (
          <span key={label}>
            <Badge
              style={{
                fontSize: '0.8rem',
                backgroundColor: SOURCE_COLORS[i % SOURCE_COLORS.length],
              }}
            >
              <FileCodeIcon className="mr-1" aria-hidden="true" />
              {label}
            </Badge>
            {i < labels.length - 1 && (
              <span className="text-muted-foreground text-sm ml-2">vs</span>
            )}
          </span>
        ))}
      </div>

      {/* Per-file stats — one column per file, wraps naturally */}
      <Card className="mb-4">
        <CardHeader>
          <strong>Comparison Overview</strong>
        </CardHeader>
        <CardContent className="py-2">
          <div className="flex flex-wrap gap-4">
            {perFileStats.map(({ label, stats }, i) => (
              <div key={label} style={{ minWidth: 200 }}>
                <div className="mb-2">
                  <Badge
                    style={{
                      fontSize: '0.7rem',
                      backgroundColor: SOURCE_COLORS[i % SOURCE_COLORS.length],
                    }}
                  >
                    {label}
                  </Badge>
                </div>
                <div className="flex gap-2 flex-wrap">
                  {[
                    { name: 'Nodes', value: stats.totalNodes.toLocaleString() },
                    { name: 'Connections', value: stats.totalEdges.toLocaleString() },
                    { name: 'Packets', value: stats.totalPackets.toLocaleString() },
                    { name: 'Data', value: formatBytes(stats.totalBytes) },
                  ].map(({ name, value }) => (
                    <div key={name} className="text-center px-2 py-1 tp-stat-box rounded border">
                      <div
                        style={{
                          fontSize: '0.65rem',
                          color: 'var(--muted-foreground)',
                          textTransform: 'uppercase',
                        }}
                      >
                        {name}
                      </div>
                      <div style={{ fontSize: '0.9rem', fontWeight: 600 }}>{value}</div>
                    </div>
                  ))}
                </div>
              </div>
            ))}
          </div>
          <div className="mt-2 text-muted-foreground text-sm">
            {filteredNodes.length} nodes · {filteredEdges.length} connections shown
          </div>
        </CardContent>
      </Card>

      {totalNodes > NODE_LIMIT_PRESETS[0] &&
        (() => {
          const presets = NODE_LIMIT_PRESETS.filter(p => p < totalNodes);
          const applyCustom = () => {
            const n = parseInt(customInput, 10);
            if (!isNaN(n) && n > 0) setNodeLimit(Math.min(n, totalNodes));
            setCustomInput('');
          };
          return (
            <Alert variant="info" className="mb-4">
              <div className="flex items-start gap-2 flex-wrap">
                <div className="grow">
                  <div>
                    {hiddenNodes > 0 ? (
                      <>
                        Showing the <strong>{nodeLimit} most significant nodes</strong> (
                        {hiddenNodes} hidden). Ranked by traffic volume, risk signals, and
                        connectivity.
                      </>
                    ) : (
                      <>
                        Showing <strong>all {totalNodes} nodes</strong>. Ranked by traffic volume,
                        risk signals, and connectivity.
                      </>
                    )}
                  </div>
                  <div className="flex items-center gap-2 mt-2 flex-wrap">
                    <span className="text-muted-foreground text-sm font-semibold mr-1">Show:</span>
                    {presets.map(p => (
                      <Button
                        key={p}
                        size="sm"
                        variant={nodeLimit === p ? 'default' : 'outline'}
                        style={{ minWidth: 52 }}
                        onClick={() => setNodeLimit(p)}
                      >
                        Top {p}
                      </Button>
                    ))}
                    <Button
                      size="sm"
                      variant={nodeLimit >= totalNodes ? 'default' : 'outline'}
                      style={{ minWidth: 52 }}
                      onClick={() => setNodeLimit(totalNodes)}
                    >
                      All {totalNodes}
                    </Button>
                    <span className="text-muted-foreground text-sm ml-2 mr-1">or</span>
                    <div className="tp-input-group" style={{ width: 120 }}>
                      <Input
                        type="number"
                        placeholder="Custom…"
                        min={1}
                        max={totalNodes}
                        value={customInput}
                        onChange={e => setCustomInput(e.target.value)}
                        onKeyDown={e => e.key === 'Enter' && applyCustom()}
                        onBlur={applyCustom}
                        className="h-8 text-sm"
                      />
                    </div>
                  </div>
                </div>
              </div>
            </Alert>
          );
        })()}

      {/* Filters */}
      <div className="mb-4">
        <NetworkControls
          activeLegendProtocols={activeLegendProtocols}
          onLegendProtocolClick={toggleLegendProtocol}
          onLegendProtocolClear={() => setActiveLegendProtocols([])}
          activeNodeFilters={activeNodeFilters}
          onNodeFilterClick={toggleNodeFilter}
          onNodeFilterClear={() => setActiveNodeFilters([])}
          presentIdentities={presentIdentities}
          presentEdgeLegendKeys={presentEdgeLegendKeys}
          ipFilter={ipFilter}
          onIpFilterChange={setIpFilter}
          portFilter={portFilter}
          onPortFilterChange={setPortFilter}
          activeAppFilters={activeAppFilters}
          onAppFilterClick={toggleAppFilter}
          onAppFilterClear={() => setActiveAppFilters([])}
          presentAppNames={presentAppNames}
          activeL7Protocols={activeL7Protocols}
          onL7ProtocolClick={toggleL7Protocol}
          onL7ProtocolClear={() => setActiveL7Protocols([])}
          presentL7Protocols={presentL7Protocols}
          activeCategories={activeCategories}
          onCategoryClick={toggleCategory}
          onCategoryClear={() => setActiveCategories([])}
          presentCategories={presentCategories}
          activeRiskTypes={activeRiskTypes}
          onRiskTypeClick={toggleRiskType}
          onRiskTypeClear={() => setActiveRiskTypes([])}
          presentRiskTypes={presentRiskTypes}
          activeCustomSigs={activeCustomSigs}
          onCustomSigClick={toggleCustomSig}
          onCustomSigClear={() => setActiveCustomSigs([])}
          presentCustomSigs={presentCustomSigs}
          activeFileTypes={activeFileTypes}
          onFileTypeClick={toggleFileType}
          onFileTypeClear={() => setActiveFileTypes([])}
          presentFileTypes={presentFileTypes}
          activeCountries={activeCountries}
          onCountryClick={toggleCountry}
          onCountryClear={() => setActiveCountries([])}
          presentCountries={presentCountries}
          hasRisksOnly={hasRisksOnly}
          onHasRisksOnlyChange={setHasRisksOnly}
          activeFilterCount={activeFilterCount}
          onClearAllFilters={clearAllFilters}
          defaultCollapsed
        />
      </div>

      {/* Source toggle pills */}
      <div className="flex items-center gap-2 mb-4 flex-wrap">
        <span className="text-sm text-muted-foreground">Show:</span>
        {labels.map((label, i) => {
          const color = SOURCE_COLORS[i % SOURCE_COLORS.length];
          const hidden = hiddenSources.has(label);
          return (
            <Button
              key={label}
              size="sm"
              style={{
                backgroundColor: hidden ? 'transparent' : color,
                borderColor: color,
                color: hidden ? color : '#fff',
              }}
              onClick={() => toggleSource(label)}
              title={hidden ? `Show ${label}` : `Hide ${label}`}
            >
              <Icon name={hidden ? 'bi-eye-slash' : 'bi-eye'} className="mr-1" aria-hidden="true" />
              {label}
            </Button>
          );
        })}
        <span className="text-sm text-muted-foreground ml-4">
          <LayersIcon className="mr-1" aria-hidden="true" />
          Layered badge = present in multiple files
        </span>
      </div>

      {/* Graph */}
      <div className="grid grid-cols-12 gap-x-6">
        <div className="col-span-12">
          <Card ref={graphCardRef}>
            <CardHeader className="flex flex-wrap justify-between items-center gap-2">
              <strong>Topology Diagram</strong>
              <FullscreenToggle
                isFullscreen={isFullscreen}
                onToggle={toggleFullscreen}
                hintSignal={fullscreenHint}
                hintId="fullscreen-hint-compare"
              />
            </CardHeader>
            <CardContent className="p-0 network-diagram-graph-body">
              <NetworkGraph
                key={layoutType}
                onFitViewRepeated={() => setFullscreenHint(n => n + 1)}
                nodes={filteredNodes}
                edges={filteredEdges}
                onNodeClick={node => setSelectedNode(node)}
                layoutType={layoutType}
                onLayoutChange={setLayoutType}
                primarySource={primaryLabel}
              />
            </CardContent>
          </Card>
        </div>
      </div>

      {selectedNode && (
        <EntityDetailModal
          {...graphNodeEntity(selectedNode)}
          fileId={
            selectedNode.data.sources?.[0]
              ? (fileIds[labels.indexOf(selectedNode.data.sources[0])] ?? fileIds[0])
              : fileIds[0]
          }
          graphNode={selectedNode}
          graphEdges={mergedEdges}
          onNavigate={navigate}
          onClose={() => setSelectedNode(null)}
        />
      )}
    </div>
  );
};
