import { usePermission } from '@/features/me/useMe';
import {
  EMPTY_MAP_EDITS,
  groupingEdits,
  networkMapEditsService,
  newSinceArranged,
  withKnown,
  type MapEditsCarriedFrom,
  type NetworkMapEdits,
} from '@/features/network/services/networkMapEdits';
import { NetworkMapGroupsModal } from '@/features/network/components/NetworkMapGroupsModal';
import { MapArrangementsDrawer } from '@/features/network/components/MapArrangementsDrawer';
import { useStore } from '@/store';
import {
  buildGroupTree,
  layoutGroups,
  leafGroups,
} from '@/features/network/services/networkGroups';
import { downloadDrawio, toDrawio } from '@components/network/NetworkGraph/drawioExport';
import { buildNodeLines } from '@components/network/NetworkGraph/nodeLines';
import { usePacketReplay } from '@/features/network/hooks/usePacketReplay';
import { PacketReplayBar } from '@/features/network/components/PacketReplayBar';
import type { AxisMode } from '@/features/network/components/PlayByControl';
import { flightsFor, type ConversationEnds } from '@/features/network/services/packetReplay';
import { getProtocolColor } from '@/features/network/constants';
import { clusterApi } from '@/features/cluster/services/clusterApi';
import { dnsNamesByIp } from '@/features/network/services/networkGroups';
import {
  networkSegmentService,
  unansweredNames,
  type NetworkSegment,
} from '@/features/networkSegments/networkSegmentService';
import { customPrivateRangeService } from '@/features/cluster/services/customPrivateRangeService';
import type { CustomPrivateRange } from '@/features/cluster/types/customPrivateRange.types';
import type { GraphLayoutType } from '@/features/network/types';
import { FullscreenToggle } from '@components/common/FullscreenToggle';
import { useNetworkContext } from '@/features/detectionRules/useNetworkContext';
import { useState, useMemo, useRef, useEffect, type MutableRefObject, type ReactNode } from 'react';
import { useNavigate } from 'react-router-dom';
import './NetworkDiagramView.css';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader } from '@/components/ui/card';
import { Label } from '@/components/ui/label';
import { NativeSelect } from '@/components/ui/native-select';
import { Check } from '@components/common/Check';
import {
  Dialog,
  DialogContent,
  DialogHeader,
  DialogTitle,
  DialogFooter,
} from '@/components/ui/dialog';
import { Alert } from '@components/common/Alert';
import type { GraphNode } from '@/features/network/types';
import {
  useNetworkData,
  CONVERSATION_LIMIT_ENABLED,
  NODE_LIMIT_PRESETS,
} from '@/features/network/hooks/useNetworkData';
import { buildActiveFilterLabels, toggleSet } from '@/features/network/constants';
import { edgeMatchesLegendKey } from '@/features/network/services/networkService';
import { nodeIdentityKey } from '@/utils/deviceType';
import { NetworkGraph } from '@components/network/NetworkGraph';
import { TimeScrubber } from '@/features/network/components/TimeScrubber';
import {
  activeInWindow,
  timeBounds,
  unseenByWindowEnd,
  type TimeWindow,
} from '@/features/network/services/timeWindow';
import type {
  EdgeColorMode,
  EdgeRouting,
  NodeHighlight,
} from '@components/network/NetworkGraph/NetworkGraph';
import { edgeBytesRange } from '@components/network/NetworkGraph/NetworkGraph';
import type { VolumePair } from '@components/network/VolumeHeatmap';
import { VolumeLegend } from '@components/network/VolumeLegend';
import { useResolvedDark } from '@/utils/useResolvedDark';
import { useEscapeLayer } from '@/utils/useEscapeLayer';
import { NetworkControls } from '@components/network/NetworkControls';
import type { NetworkFilterCounts } from '@components/network/NetworkControls/NetworkControls';
import { SideDrawer, FilterDrawerFooter } from '@components/common/SideDrawer';
import { TrafficCard } from '@components/network/TrafficCard';
import { EntityDetailModal, graphNodeEntity } from '@components/common/EntityDetailModal';
import { applyFocus } from '@/features/network/services/neighbourhood';
import { collapseDevices } from '@/features/network/services/collapseDevices';
import { plural } from '@/utils/formatters';
import { isHostAddress } from '@/utils/ipClassification';
import { GraphFocusBar } from '@components/network/GraphFocusBar/GraphFocusBar';
import { NodeLabelSettingsModal } from '@components/network/NodeLabelSettingsModal';
import { DownloadMapDialog } from '@components/network/DownloadMapDialog';
import { LoadingSpinner } from '@components/common/LoadingSpinner';
import { ErrorMessage } from '@components/common/ErrorMessage';
import type { NetworkDiagramFilterState, NetworkGraphState } from '@/pages/Analysis/AnalysisPage';
import type { AnalysisData } from '@/types';
import {
  ChartLineIcon,
  CornerUpLeftIcon,
  DownloadIcon,
  ExpandIcon,
  InfoIcon,
  BookmarkIcon,
  LibraryIcon,
  NetworkIcon,
  ShieldAlertIcon,
  SignpostIcon,
  TagsIcon,
  TargetIcon,
  TriangleAlertIcon,
  WorkflowIcon,
} from 'lucide-react';

/** New devices named in the map's tray; the rest are counted. */
const NEW_DEVICES_SHOWN = 8;

export interface NetworkDiagramMonitorExtras {
  /** Change highlights for this capture, keyed by node label (IP or MAC). */
  highlights?: Map<string, NodeHighlight>;
  /** Devices to draw that aren't in this capture (gone since the one before), shown faint. */
  ghostNodes?: GraphNode[];
  /** Under the graph card: the capture's gone devices, its legend. */
  belowGraph?: ReactNode;
}

interface NetworkDiagramViewProps {
  fileId: string;
  /** The capture's analysis summary, when the caller has it (it sharpens the node ranking). */
  data?: AnalysisData;
  networkDiagramFilters: NetworkDiagramFilterState;
  /** Where the report reads what the graph is showing. */
  networkGraphStateRef?: MutableRefObject<NetworkGraphState>;
  /** View in this network (its detection rules); defaults to the one in the address. */
  networkId?: string;
  /** The analysis page's title and intro; off where the caller has its own. */
  showTitle?: boolean;
  /** Tighter chrome for a narrower pane: a one-row traffic strip and a slim node-limit line. */
  compact?: boolean;
  monitor?: NetworkDiagramMonitorExtras;
}

/**
 * The network diagram: traffic counts, the graph with its controls (filters, edge colours, groups,
 * labels, draw.io, fullscreen, the play bar) and the host modal. The analysis page's Network tab,
 * and a Monitor capture's Map.
 */
export const NetworkDiagramView = ({
  fileId,
  data,
  networkGraphStateRef,
  networkDiagramFilters,
  networkId,
  showTitle = true,
  compact = false,
  monitor,
}: NetworkDiagramViewProps) => {
  const {
    nodeLimit,
    setNodeLimit,
    ipFilter,
    setIpFilter,
    portFilter,
    setPortFilter,
    hasRisksOnly,
    setHasRisksOnly,
    activeLegendProtocols,
    setActiveLegendProtocols,
    activeNodeFilters,
    setActiveNodeFilters,
    activeAppFilters,
    setActiveAppFilters,
    activeL7Protocols,
    setActiveL7Protocols,
    activeCategories,
    setActiveCategories,
    activeRiskTypes,
    setActiveRiskTypes,
    activeCustomSigs,
    setActiveCustomSigs,
    activeFileTypes,
    setActiveFileTypes,
    activeCountries,
    setActiveCountries,
    activeGhostFilters,
    setActiveGhostFilters,
    focus,
    setFocus,
  } = networkDiagramFilters;

  // Draft value for the custom node count input — only applied on Enter/blur
  const [showSignificanceModal, setShowSignificanceModal] = useState(false);
  const [showFilterModal, setShowFilterModal] = useState(false);
  const [showLabelModal, setShowLabelModal] = useState(false);
  // In a network, its own detection rules' matches show on the edges too (#925 phase 3).
  const [addressNetwork] = useNetworkContext();
  const networkContext = networkId ?? addressNetwork;
  const {
    nodes: capturedNodes,
    edges,
    stats,
    loading,
    error,
    refetch,
    hiddenNodes,
    hiddenNodesList,
    crossEdges,
    deviceLinks,
  } = useNetworkData(fileId, data, nodeLimit, networkContext);
  // A Monitor capture can add the devices gone since the capture before, drawn faint.
  const ghostNodes = monitor?.ghostNodes;
  // The names clients nobody answered asked under: their MAC-only nodes are drawn by that name.
  const [askedNames, setAskedNames] = useState<Map<string, string>>(() => new Map());
  const nodes = useMemo(() => {
    const all = ghostNodes?.length ? [...capturedNodes, ...ghostNodes] : capturedNodes;
    if (askedNames.size === 0) return all;
    return all.map(n => {
      const name = n.data.isL2 ? askedNames.get(n.id.toLowerCase()) : undefined;
      if (!name || n.data.hostname) return n;
      return {
        ...n,
        label: name,
        data: { ...n.data, hostname: name, hostnameSource: 'dhcp' as const },
      };
    });
  }, [capturedNodes, ghostNodes, askedNames]);

  // The network map layout's grouping: networks from DHCP/VLANs, and what counts as local.
  const [networkSegments, setNetworkSegments] = useState<NetworkSegment[]>([]);
  const [customPrivateRanges, setCustomPrivateRanges] = useState<CustomPrivateRange[]>([]);
  const [dnsNames, setDnsNames] = useState<Map<string, string> | undefined>(undefined);
  useEffect(() => {
    let live = true;
    networkSegmentService
      .get(fileId)
      .then(r => {
        if (!live) return;
        setNetworkSegments(r.segments);
        setAskedNames(unansweredNames(r));
      })
      .catch(() => {
        if (!live) return;
        setNetworkSegments([]);
        setAskedNames(new Map());
      });
    customPrivateRangeService
      .list()
      .then(r => live && setCustomPrivateRanges(r))
      .catch(() => live && setCustomPrivateRanges([]));
    // Names internet hosts were looked up by, from every DNS server's query log.
    clusterApi
      .getDnsServers(fileId)
      .then(servers => Promise.all(servers.map(s => clusterApi.getDnsQueryLog(fileId, s.serverIp))))
      .then(logs => live && setDnsNames(dnsNamesByIp(logs)))
      .catch(() => live && setDnsNames(undefined));
    return () => {
      live = false;
    };
  }, [fileId]);

  // The analyst's edits to the network map (#649): moves, their own groups, names and notes. Saved per capture.
  const mapPermission = usePermission('NETWORK_MAP');
  const [mapEdits, setMapEdits] = useState<NetworkMapEdits>(EMPTY_MAP_EDITS);
  const [mapHistory, setMapHistory] = useState<NetworkMapEdits[]>([]);
  const [mapError, setMapError] = useState<string | null>(null);
  const [confirmMapReset, setConfirmMapReset] = useState(false);
  // In a monitored network, the arrangement of an earlier snapshot, until this capture has its own.
  const [mapCarriedFrom, setMapCarriedFrom] = useState<MapEditsCarriedFrom | null>(null);
  // The Groups dialog, and the group it opened on (from a click on a box's name).
  const [groupsDialog, setGroupsDialog] = useState<{ focus?: string } | null>(null);
  const [showArrangements, setShowArrangements] = useState(false);
  useEffect(() => {
    let live = true;
    setMapEdits(EMPTY_MAP_EDITS);
    setMapHistory([]);
    setMapCarriedFrom(null);
    networkMapEditsService
      .load(fileId)
      .then(r => {
        if (!live) return;
        setMapEdits(r.edits);
        setMapCarriedFrom(r.carriedFrom);
      })
      .catch(() => live && setMapEdits(EMPTY_MAP_EDITS));
    return () => {
      live = false;
    };
  }, [fileId]);
  /** Applies a change now, saves it, and keeps the previous version for Undo. */
  // Each save records the devices on the map, so the next load can list those new since (#649).
  // The capture's own devices: not the faint ones a monitor adds for devices gone since.
  const stampKnown = (e: NetworkMapEdits) =>
    capturedNodes.length > 0
      ? withKnown(
          e,
          capturedNodes.map(n => n.id)
        )
      : e;
  const editMap = (edited: NetworkMapEdits) => {
    const next = stampKnown(edited);
    const previous = mapEdits;
    setMapHistory(h => [...h.slice(-49), previous]);
    setMapEdits(next);
    setMapError(null);
    const carried = mapCarriedFrom;
    setMapCarriedFrom(null);
    networkMapEditsService.save(fileId, next).catch(() => {
      setMapCarriedFrom(carried);
      setMapEdits(previous);
      setMapHistory(h => h.slice(0, -1));
      setMapError("The network map change couldn't be saved, so it was undone.");
    });
  };
  const baseGrouping = { segments: networkSegments, customRanges: customPrivateRanges, dnsNames };
  const moveDevice = (nodeId: string, groupId: string) => {
    // Back into its automatic group: no placement needed.
    const auto = leafGroups(
      buildGroupTree(filteredNodes, { ...baseGrouping, userGroups: mapEdits.groups })
    );
    const automatic = [...auto.values()].find(g => g.nodeIds.includes(nodeId))?.id;
    const placements = { ...mapEdits.placements };
    if (groupId === automatic) delete placements[nodeId];
    else placements[nodeId] = groupId;
    editMap({ ...mapEdits, placements });
  };
  const undoMapEdit = () => {
    const previous = mapHistory[mapHistory.length - 1];
    if (!previous) return;
    const current = mapEdits;
    setMapHistory(h => h.slice(0, -1));
    setMapEdits(previous);
    networkMapEditsService.save(fileId, stampKnown(previous)).catch(() => {
      setMapEdits(current);
      setMapError("The undo couldn't be saved.");
    });
  };
  const resetMap = () => {
    setConfirmMapReset(false);
    const previous = mapEdits;
    setMapEdits(EMPTY_MAP_EDITS);
    setMapHistory([]);
    const carried = mapCarriedFrom;
    setMapCarriedFrom(null);
    networkMapEditsService.reset(fileId).catch(() => {
      setMapCarriedFrom(carried);
      setMapEdits(previous);
      setMapError("The network map couldn't be reset.");
    });
  };
  // Devices on the map that weren't when it was arranged: placed automatically, listed to check.
  const newDevices = useMemo(() => {
    const ids = new Set(
      newSinceArranged(
        capturedNodes.map(n => n.id),
        mapEdits
      )
    );
    // Broadcast and multicast addresses are on the map, but there's no device to place.
    return nodes.filter(n => ids.has(n.id) && isHostAddress(n.data.ip));
  }, [capturedNodes, nodes, mapEdits]);
  const mapEdited =
    Object.keys(mapEdits.placements).length > 0 ||
    mapEdits.groups.length > 0 ||
    Object.keys(mapEdits.names).length > 0 ||
    Object.keys(mapEdits.notes).length > 0;

  // The network map, as a draw.io diagram: grouped the same way, whatever layout is showing.
  const nodeLabelConfig = useStore(st => st.nodeLabelConfig);
  const setNodeLabelConfig = useStore(st => st.setNodeLabelConfig);
  // How the map keeps edges from running through devices; kept with the label settings.
  const edgeRouting: EdgeRouting = nodeLabelConfig.edgeRouting ?? 'bend';
  // Download asks first: the export uses the labels, filters and groups set now (#1632).
  const [confirmDownload, setConfirmDownload] = useState(false);
  const downloadMap = () => {
    const layout = layoutGroups(
      buildGroupTree(filteredNodes, {
        segments: networkSegments,
        customRanges: customPrivateRanges,
        dnsNames,
        deviceLinks: shownDeviceLinks,
        ...groupingEdits(mapEdits),
      })
    );
    const name = (data?.fileName ?? 'capture').replace(/\.(pcapng|pcap|cap)$/i, '');
    downloadDrawio(
      toDrawio(
        layout,
        filteredNodes,
        filteredEdges,
        n => buildNodeLines(n, nodeLabelConfig),
        `${name} — network map`
      ),
      `${name}-network-map`
    );
  };

  const navigate = useNavigate();
  const [selectedNode, setSelectedNode] = useState<GraphNode | null>(null);

  const toggleGhostFilter = toggleSet(setActiveGhostFilters);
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
    setActiveGhostFilters([]);
    setHasRisksOnly(false);
  };

  // The network map is the default here: devices grouped by network, subnet and type.
  const [layoutType, setLayoutType] = useState<GraphLayoutType>('grouped');

  const isDark = useResolvedDark();
  const [edgeColorMode, setEdgeColorMode] = useState<EdgeColorMode>('transport');
  const [selectedPair, setSelectedPair] = useState<VolumePair | null>(null);

  const graphCardRef = useRef<HTMLDivElement>(null);
  const [isFullscreen, setIsFullscreen] = useState(false);

  const toggleFullscreen = () => setIsFullscreen(f => !f);

  // Fullscreen is the bottom Escape layer: the filter/label modals (dialogs, which stack above
  // the fullscreen card) and the node detail panel (its own layer) each own Escape while open, so
  // leaving fullscreen is what happens once nothing is stacked over it.
  useEscapeLayer(() => setIsFullscreen(false), { enabled: isFullscreen, ref: graphCardRef });

  // ─── "Present" sets: only show options that exist in the data ───────────────

  const presentIdentities = useMemo(() => {
    const ids = new Set<string>();
    nodes.forEach(n => ids.add(nodeIdentityKey(n.data)));
    return ids;
  }, [nodes]);

  const presentEdgeLegendKeys = useMemo(() => {
    const keys = new Set<string>();
    edges.forEach(edge => {
      const proto = edge.data.protocol.toUpperCase();
      const app = (edge.data.appName ?? '').toUpperCase();
      ['HTTP', 'HTTPS', 'DNS', 'TCP', 'UDP', 'ICMP', 'ARP', 'STP', 'LLDP', 'CDP', 'EAPOL'].forEach(
        key => {
          if (edgeMatchesLegendKey(proto, app, key)) keys.add(key);
        }
      );
    });
    return keys;
  }, [edges]);

  const presentAppNames = useMemo(() => {
    const names = new Set<string>();
    edges.forEach(e => {
      if (e.data.appName) names.add(e.data.appName);
    });
    return [...names].sort();
  }, [edges]);

  const presentL7Protocols = useMemo(() => {
    const vals = new Set<string>();
    edges.forEach(e => {
      if (e.data.l7Protocol) vals.add(e.data.l7Protocol);
    });
    return [...vals].sort();
  }, [edges]);

  const presentCategories = useMemo(() => {
    const vals = new Set<string>();
    edges.forEach(e => {
      if (e.data.category) vals.add(e.data.category);
    });
    return [...vals].sort();
  }, [edges]);

  const presentRiskTypes = useMemo(() => {
    const vals = new Set<string>();
    edges.forEach(e => e.data.flowRisks?.forEach(r => vals.add(r)));
    return [...vals].sort();
  }, [edges]);

  const presentCustomSigs = useMemo(() => {
    const vals = new Set<string>();
    edges.forEach(e => e.data.customSignatures?.forEach(s => vals.add(s)));
    return [...vals].sort();
  }, [edges]);

  const presentFileTypes = useMemo(() => {
    const vals = new Set<string>();
    edges.forEach(e => e.data.detectedFileTypes?.forEach(f => vals.add(f)));
    return [...vals].sort();
  }, [edges]);

  // Chip counts for the filter drawer: connections per value, devices per identity.
  const filterCounts = useMemo<NetworkFilterCounts>(() => {
    const bump = (m: Record<string, number>, k: string | undefined | null) => {
      if (k) m[k] = (m[k] ?? 0) + 1;
    };
    const c: NetworkFilterCounts = {
      identities: {},
      legend: {},
      apps: {},
      l7Protocols: {},
      categories: {},
      riskTypes: {},
      customSigs: {},
      fileTypes: {},
      countries: {},
    };
    nodes.forEach(n => bump(c.identities, nodeIdentityKey(n.data)));
    edges.forEach(e => {
      const proto = e.data.protocol.toUpperCase();
      const app = (e.data.appName ?? '').toUpperCase();
      presentEdgeLegendKeys.forEach(key => {
        if (edgeMatchesLegendKey(proto, app, key)) bump(c.legend, key);
      });
      bump(c.apps, e.data.appName);
      bump(c.l7Protocols, e.data.l7Protocol);
      bump(c.categories, e.data.category);
      new Set(e.data.flowRisks ?? []).forEach(r => bump(c.riskTypes, r));
      new Set(e.data.customSignatures ?? []).forEach(r => bump(c.customSigs, r));
      new Set(e.data.detectedFileTypes ?? []).forEach(r => bump(c.fileTypes, r));
      new Set([e.data.srcCountry, e.data.dstCountry].filter(Boolean)).forEach(r =>
        bump(c.countries, r)
      );
    });
    return c;
  }, [nodes, edges, presentEdgeLegendKeys]);

  const presentGhostFlags = useMemo(() => {
    const flags = new Set<string>();
    nodes.forEach(n => n.data.ghostFlags?.forEach(f => flags.add(f)));
    return flags;
  }, [nodes]);

  // country options as "code|name" strings (matching ConversationFilterPanel convention)
  const presentCountries = useMemo(() => {
    const map = new Map<string, string>();
    edges.forEach(e => {
      // The EdgeData only stores the country code; full name not available here.
      // Show code|code so the display is consistent with the flag helper.
      if (e.data.srcCountry) map.set(e.data.srcCountry, e.data.srcCountry);
      if (e.data.dstCountry) map.set(e.data.dstCountry, e.data.dstCountry);
    });
    return [...map.entries()].map(([code]) => code).sort();
  }, [edges]);

  // ─── Filter logic ────────────────────────────────────────────────────────────

  const { filteredNodes: attributeNodes, filteredEdges: attributeEdges } = useMemo(() => {
    let filtered = edges;

    if (hasRisksOnly) {
      filtered = filtered.filter(e => e.data.hasRisks);
    }

    if (activeLegendProtocols.length > 0) {
      filtered = filtered.filter(edge => {
        const proto = edge.data.protocol.toUpperCase();
        const app = (edge.data.appName ?? '').toUpperCase();
        return activeLegendProtocols.some(key => edgeMatchesLegendKey(proto, app, key));
      });
    }

    if (activeAppFilters.length > 0) {
      filtered = filtered.filter(e => activeAppFilters.includes(e.data.appName ?? ''));
    }

    if (activeL7Protocols.length > 0) {
      filtered = filtered.filter(e => activeL7Protocols.includes(e.data.l7Protocol ?? ''));
    }

    if (activeCategories.length > 0) {
      filtered = filtered.filter(e => activeCategories.includes(e.data.category ?? ''));
    }

    if (activeRiskTypes.length > 0) {
      filtered = filtered.filter(e => activeRiskTypes.some(r => e.data.flowRisks?.includes(r)));
    }

    if (activeCustomSigs.length > 0) {
      filtered = filtered.filter(e =>
        activeCustomSigs.some(s => e.data.customSignatures?.includes(s))
      );
    }

    if (activeFileTypes.length > 0) {
      filtered = filtered.filter(e =>
        activeFileTypes.some(f => e.data.detectedFileTypes?.includes(f))
      );
    }

    if (activeCountries.length > 0) {
      filtered = filtered.filter(
        e =>
          activeCountries.includes(e.data.srcCountry ?? '') ||
          activeCountries.includes(e.data.dstCountry ?? '')
      );
    }

    if (activeNodeFilters.length > 0) {
      const matchingIds = new Set(
        nodes
          .filter(n =>
            activeNodeFilters.some(key => {
              if (key.startsWith('id:')) return nodeIdentityKey(n.data) === key.slice(3);
              return false;
            })
          )
          .map(n => n.id)
      );
      filtered = filtered.filter(e => matchingIds.has(e.source) || matchingIds.has(e.target));
    }

    if (portFilter) {
      const portNum = parseInt(portFilter, 10);
      if (!isNaN(portNum)) {
        filtered = filtered.filter(e => e.data.srcPort === portNum || e.data.dstPort === portNum);
      }
    }

    // Ghost filter: hide nodes matching active ghost types and their edges
    const hiddenGhostIds = new Set<string>(
      activeGhostFilters.length > 0
        ? nodes
            .filter(n => n.data.ghostFlags?.some(flag => activeGhostFilters.includes(flag)))
            .map(n => n.id)
        : []
    );
    if (hiddenGhostIds.size > 0) {
      filtered = filtered.filter(
        e => !hiddenGhostIds.has(e.source) && !hiddenGhostIds.has(e.target)
      );
    }

    const hasActiveFilters =
      activeLegendProtocols.length > 0 ||
      activeNodeFilters.length > 0 ||
      activeAppFilters.length > 0 ||
      activeL7Protocols.length > 0 ||
      activeCategories.length > 0 ||
      activeRiskTypes.length > 0 ||
      activeCustomSigs.length > 0 ||
      activeFileTypes.length > 0 ||
      activeCountries.length > 0 ||
      activeGhostFilters.length > 0 ||
      hasRisksOnly ||
      ipFilter.length > 0 ||
      portFilter.length > 0;

    const ipLower = ipFilter.toLowerCase();
    // Start with ghost-hidden nodes already excluded so IP search can't resurface them.
    let visibleNodes = nodes.filter(n => !hiddenGhostIds.has(n.id));
    if (ipFilter) {
      visibleNodes = visibleNodes.filter(
        n =>
          n.data.ip.toLowerCase().includes(ipLower) ||
          (n.data.hostname ?? '').toLowerCase().includes(ipLower)
      );
    }

    if (hasActiveFilters) {
      const matchedByIp = new Set(visibleNodes.map(n => n.id));
      if (ipFilter) {
        filtered = filtered.filter(e => matchedByIp.has(e.source) || matchedByIp.has(e.target));
      }
      const visibleNodeIds = new Set<string>();
      filtered.forEach(e => {
        visibleNodeIds.add(e.source);
        visibleNodeIds.add(e.target);
      });
      visibleNodes = nodes.filter(
        n =>
          !hiddenGhostIds.has(n.id) &&
          (visibleNodeIds.has(n.id) || (ipFilter && matchedByIp.has(n.id)))
      );
    }

    return { filteredNodes: visibleNodes, filteredEdges: filtered };
  }, [
    nodes,
    edges,
    activeLegendProtocols,
    activeNodeFilters,
    activeAppFilters,
    activeL7Protocols,
    activeCategories,
    activeRiskTypes,
    activeCustomSigs,
    activeFileTypes,
    activeCountries,
    activeGhostFilters,
    hasRisksOnly,
    ipFilter,
    portFilter,
  ]);

  // Relational selection (#647): after the filters, so "within 2 hops of X" means of what's shown.
  // One node per device (#648): off by default, so a move reads as the two addresses it joined.
  const [oneNodePerDevice, setOneNodePerDevice] = useState(false);
  const { filteredNodes, filteredEdges, focusEmpty, routeHops, movedDevices } = useMemo(() => {
    // A broadcast or multicast address can be a contact, never a route (#647).
    const hostIds = new Set(attributeNodes.filter(n => isHostAddress(n.data.ip)).map(n => n.id));
    const r = applyFocus(focus, attributeNodes, attributeEdges, id => hostIds.has(id));
    const shown = new Set(r.nodes.map(n => n.id));
    const moved = new Set(
      deviceLinks.filter(l => shown.has(l.from) && shown.has(l.to)).map(l => l.mac)
    ).size;
    const c = oneNodePerDevice && moved > 0 ? collapseDevices(r.nodes, r.edges, deviceLinks) : r;
    return {
      filteredNodes: c.nodes,
      filteredEdges: c.edges,
      focusEmpty: r.empty,
      routeHops: r.hops,
      movedDevices: moved,
    };
  }, [focus, attributeNodes, attributeEdges, deviceLinks, oneNodePerDevice]);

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
    activeGhostFilters.length +
    (ipFilter ? 1 : 0) +
    (portFilter ? 1 : 0) +
    (hasRisksOnly ? 1 : 0);

  // Volume range of the *current* view. Derived with the same helper the graph
  // paints with, so the legend can never describe a different domain than the
  // edges it explains.
  const edgeRange = useMemo(() => edgeBytesRange(filteredEdges), [filteredEdges]);

  // Time axis: the capture's span, and what was active in the chosen window (null = all of it).
  const [timeWindow, setTimeWindow] = useState<TimeWindow | null>(null);
  // Traffic dots along the edges: on unless the system asks for reduced motion.
  const [animateTraffic, setAnimateTraffic] = useState(
    () =>
      !(
        typeof window !== 'undefined' &&
        window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
      )
  );
  const bounds = useMemo(() => timeBounds(edges), [edges]);
  useEffect(() => setTimeWindow(null), [fileId]);
  // Nodes not seen yet by the window's end are hidden when that option is on.
  const [appearWhenSeen, setAppearWhenSeen] = useState(false);
  const [fullscreenHint, setFullscreenHint] = useState(0);
  const [unseenStyle, setUnseenStyle] = useState<'hide' | 'faint'>('hide');
  // Play by a sliding time window, or packet by packet (replay).
  const [axisMode, setAxisMode] = useState<AxisMode>('window');
  useEffect(() => setAxisMode('window'), [fileId]);
  const replay = usePacketReplay(fileId, axisMode === 'packets');
  // In replay, the graph shows the instant of the current moment: the conversations open then.
  const replayT = axisMode === 'packets' ? replay.moment?.t : undefined;
  const axisWindow = useMemo<TimeWindow | null>(
    () =>
      axisMode === 'packets'
        ? replayT != null
          ? { from: replayT, to: replayT }
          : null
        : timeWindow,
    [axisMode, replayT, timeWindow]
  );
  const windowActive = useMemo(() => {
    const ghostIds = ghostNodes?.length ? new Set(ghostNodes.map(n => n.id)) : null;
    if (!axisWindow) {
      if (!ghostIds) return null;
      // No window: everything active, the ghosts faint.
      return {
        nodeIds: new Set(filteredNodes.map(n => n.id)),
        edgeIds: new Set(filteredEdges.map(e => e.id)),
        faintNodeIds: ghostIds,
      };
    }
    const active = { ...activeInWindow(filteredEdges, axisWindow), window: axisWindow };
    const withGhosts = <T extends object>(w: T & { faintNodeIds?: Set<string> }) =>
      ghostIds ? { ...w, faintNodeIds: new Set([...(w.faintNodeIds ?? []), ...ghostIds]) } : w;
    if (!appearWhenSeen) return withGhosts(active);
    const unseen = unseenByWindowEnd(filteredEdges, axisWindow);
    return unseenStyle === 'faint'
      ? withGhosts({ ...active, faintNodeIds: unseen })
      : withGhosts({ ...active, hiddenNodeIds: unseen });
  }, [filteredEdges, filteredNodes, axisWindow, appearWhenSeen, unseenStyle, ghostNodes]);
  // Each conversation's ends on the graph, so a replayed packet knows which edge to fly along.
  const conversationEnds = useMemo(() => {
    const ipOf = new Map(filteredNodes.map(n => [n.id, n.data.ip]));
    const m = new Map<string, ConversationEnds>();
    for (const e of filteredEdges) {
      m.set(e.data.conversationId, {
        source: e.source,
        target: e.target,
        sourceIp: ipOf.get(e.source) ?? '',
      });
    }
    return m;
  }, [filteredEdges, filteredNodes]);
  const replayFlights = useMemo(() => {
    const m = replay.moment;
    if (axisMode !== 'packets' || !m) return null;
    const flights = flightsFor(m, conversationEnds).map(f => ({
      from: f.from,
      to: f.to,
      color: getProtocolColor(f.protocol),
    }));
    return {
      key: m.packets[0].number,
      flights,
      durationMs: Math.min(900, Math.max(180, 800 / replay.speed)),
      offGraph: m.packets.length - flights.length,
    };
  }, [axisMode, replay.moment, replay.speed, conversationEnds]);
  // Same-device links between nodes both still shown after the filters.
  const shownDeviceLinks = useMemo(() => {
    const ids = new Set(filteredNodes.map(n => n.id));
    return deviceLinks.filter(l => ids.has(l.from) && ids.has(l.to));
  }, [deviceLinks, filteredNodes]);
  const windowedEdges = useMemo(
    () =>
      windowActive ? filteredEdges.filter(e => windowActive.edgeIds.has(e.id)) : filteredEdges,
    [filteredEdges, windowActive]
  );
  const windowedNodes = useMemo(
    () =>
      windowActive ? filteredNodes.filter(n => windowActive.nodeIds.has(n.id)) : filteredNodes,
    [filteredNodes, windowActive]
  );

  // Cross-filter: a selected heatmap cell highlights that pair in the diagram.
  // `highlightedNodes` is keyed by node *label*, not id, so translate first.
  const pairHighlights = useMemo(() => {
    if (!selectedPair) return undefined;
    const labelById = new Map(filteredNodes.map(n => [n.id, n.label]));
    const map = new Map<string, NodeHighlight>();
    const src = labelById.get(selectedPair.source);
    const dst = labelById.get(selectedPair.target);
    if (src)
      map.set(src, { color: '#0d6efd', label: 'src', description: 'Selected pair — source' });
    if (dst)
      map.set(dst, { color: '#0d6efd', label: 'dst', description: 'Selected pair — destination' });
    return map.size > 0 ? map : undefined;
  }, [selectedPair, filteredNodes]);
  // A Monitor capture's change highlights, with the heatmap pair on top.
  const monitorHighlights = monitor?.highlights;
  const highlightedNodes = useMemo(() => {
    if (!monitorHighlights?.size) return pairHighlights;
    return new Map([...monitorHighlights, ...(pairHighlights ?? [])]);
  }, [monitorHighlights, pairHighlights]);

  // Keep the parent's ref up to date with the currently visible graph state so
  // the report button captures exactly what the user sees.
  useEffect(() => {
    if (!networkGraphStateRef) return;
    const labels = buildActiveFilterLabels({
      ipFilter,
      portFilter,
      hasRisksOnly,
      activeLegendProtocols,
      activeNodeFilters,
      activeAppFilters,
      activeL7Protocols,
      activeCategories,
      activeRiskTypes,
      activeCustomSigs,
      activeFileTypes,
      activeCountries,
      activeGhostFilters,
    });
    const nodeLimitNote =
      hiddenNodes > 0
        ? `Showing the ${nodeLimit} most significant nodes (${hiddenNodes} hidden). Ranked by traffic volume, risk signals, and connectivity.`
        : null;
    networkGraphStateRef.current = {
      filteredNodes,
      filteredEdges,
      activeFilterLabels: labels,
      nodeLimitNote,
      deviceLinks: shownDeviceLinks,
    };
  });

  if (loading) {
    return <LoadingSpinner size="large" message="Building network topology..." fullPage />;
  }

  if (error) {
    return <ErrorMessage title="Failed to Load Network Data" message={error} onRetry={refetch} />;
  }

  return (
    <div className="network-diagram-page">
      {/* Page title */}
      {showTitle && (
        <div className="mb-4">
          <h4 className="mb-0">
            <WorkflowIcon className="mr-2" aria-hidden="true" />
            Network Topology Diagram
          </h4>
        </div>
      )}

      {CONVERSATION_LIMIT_ENABLED &&
        (stats.isLimited ? (
          <Alert variant="warning" className="mb-4">
            <TriangleAlertIcon className="mr-2" aria-hidden="true" />
            <strong>Performance limit active:</strong> Showing top{' '}
            {stats.displayedConversations?.toLocaleString()} of{' '}
            {stats.totalConversations?.toLocaleString()} conversations by packet count. Set{' '}
            <code>VITE_NETWORK_DIAGRAM_CONVERSATION_LIMIT=false</code> to render all.
          </Alert>
        ) : null)}

      {/* Traffic: the totals, with the busiest pairs and the node-to-node matrix as tabs. */}
      <TrafficCard
        totals={{
          nodes: stats.totalNodes,
          edges: stats.totalEdges,
          packets: stats.totalPackets,
          bytes: stats.totalBytes,
        }}
        shown={{ nodes: filteredNodes.length, edges: filteredEdges.length }}
        nodes={windowedNodes}
        edges={windowedEdges}
        dark={isDark}
        focusedHost={selectedNode?.id ?? null}
        selectedPair={selectedPair}
        onSelectPair={setSelectedPair}
        onHostClick={setSelectedNode}
        compact={compact}
      />

      {/* How many hosts: every one up to DEFAULT_DIAGRAM_NODES; the choice shows once there are more than the smallest preset. */}
      {stats.totalNodes > NODE_LIMIT_PRESETS[0] && (
        <div className="nd-limit-slim">
          <span>
            {hiddenNodes > 0 ? (
              <>
                <b>{nodeLimit.toLocaleString()}</b> of {stats.totalNodes.toLocaleString()} hosts,
                the most significant
              </>
            ) : (
              <>
                All <b>{stats.totalNodes.toLocaleString()}</b> hosts
              </>
            )}
          </span>
          <NativeSelect
            size="sm"
            aria-label="How many hosts to show"
            value={nodeLimit >= stats.totalNodes ? 'all' : String(nodeLimit)}
            onChange={e =>
              setNodeLimit(
                e.target.value === 'all' ? stats.totalNodes : parseInt(e.target.value, 10)
              )
            }
          >
            {NODE_LIMIT_PRESETS.filter(p => p < stats.totalNodes).map(p => (
              <option key={p} value={p}>
                Top {p.toLocaleString()}
              </option>
            ))}
            {!NODE_LIMIT_PRESETS.includes(nodeLimit) && nodeLimit < stats.totalNodes && (
              <option value={nodeLimit}>Top {nodeLimit.toLocaleString()}</option>
            )}
            <option value="all">All {stats.totalNodes.toLocaleString()}</option>
          </NativeSelect>
          <Button
            variant="link"
            size="sm"
            className="p-0"
            onClick={() => setShowSignificanceModal(true)}
            aria-label="How significance is decided"
          >
            <InfoIcon aria-hidden="true" />
          </Button>
        </div>
      )}

      {/* Row 2: Graph full width */}
      <div className="grid grid-cols-12 gap-x-6">
        <div className="col-span-12">
          <Card className={isFullscreen ? 'nd-css-fullscreen' : ''} ref={graphCardRef}>
            <CardHeader className="flex flex-wrap justify-between items-center gap-x-4 gap-y-2">
              <strong className="shrink-0 whitespace-nowrap">Topology Diagram</strong>
              <div className="ml-auto flex items-center justify-end gap-x-3 gap-y-2 flex-wrap">
                {/* Colour is a single channel — transport, application, and volume are offered as
                    alternatives rather than layered, and the active one is always accompanied by
                    its legend. Transport = base protocol (TCP/UDP/ICMP); Application = deepest
                    identified protocol (HTTPS, DNS, QUIC…). */}
                <div className="flex items-center gap-2">
                  <Label className="mb-0 text-muted-foreground text-sm">Edges</Label>
                  <NativeSelect
                    size="sm"
                    aria-label="Edges"
                    style={{ width: 150 }}
                    value={edgeColorMode}
                    onChange={e => setEdgeColorMode(e.target.value as EdgeColorMode)}
                  >
                    <option value="transport">By transport</option>
                    <option value="application">By application</option>
                    <option value="volume">By volume</option>
                    <option value="hidden">Hidden</option>
                  </NativeSelect>
                </div>
                {layoutType === 'grouped' && edgeColorMode !== 'hidden' && (
                  <div className="flex items-center gap-2">
                    <Label className="mb-0 text-muted-foreground text-sm" htmlFor="edge-routing">
                      Route
                    </Label>
                    <NativeSelect
                      id="edge-routing"
                      size="sm"
                      aria-label="How edges avoid devices"
                      style={{ width: 190 }}
                      value={edgeRouting}
                      onChange={e =>
                        setNodeLabelConfig({
                          ...nodeLabelConfig,
                          edgeRouting: e.target.value as EdgeRouting,
                        })
                      }
                    >
                      <option value="bend">Bend around devices</option>
                      <option value="lanes">Along the gaps</option>
                      <option value="straight">Straight lines</option>
                    </NativeSelect>
                  </div>
                )}
                {edgeColorMode === 'volume' && (
                  <VolumeLegend
                    maxValue={edgeRange.max}
                    minValue={edgeRange.min}
                    dark={isDark}
                    variant="edge"
                    label="Edge volume"
                  />
                )}
                {layoutType === 'grouped' && (
                  <Button
                    variant="link"
                    size="sm"
                    className="p-0 text-muted-foreground"
                    onClick={() => setGroupsDialog({})}
                  >
                    <LibraryIcon aria-hidden="true" className="mr-1" />
                    Groups
                  </Button>
                )}
                {layoutType === 'grouped' && (
                  <Button
                    variant="link"
                    size="sm"
                    className="p-0 text-muted-foreground"
                    onClick={() => setShowArrangements(true)}
                  >
                    <BookmarkIcon aria-hidden="true" className="mr-1" />
                    Arrangements
                  </Button>
                )}
                {layoutType === 'grouped' && mapHistory.length > 0 && (
                  <Button
                    variant="link"
                    size="sm"
                    className="p-0 text-muted-foreground"
                    onClick={undoMapEdit}
                  >
                    <CornerUpLeftIcon aria-hidden="true" className="mr-1" />
                    Undo move
                  </Button>
                )}
                {layoutType === 'grouped' && mapEdited && mapPermission.allowed && (
                  <Button
                    variant="link"
                    size="sm"
                    className="p-0 text-muted-foreground"
                    onClick={() => setConfirmMapReset(true)}
                  >
                    Reset map
                  </Button>
                )}
                <Button
                  variant="link"
                  size="sm"
                  className="p-0 text-muted-foreground"
                  onClick={() => setConfirmDownload(true)}
                  disabled={filteredNodes.length === 0}
                  title="Download the network map as a draw.io diagram"
                  aria-label="Download the network map as a draw.io diagram"
                >
                  <DownloadIcon aria-hidden="true" />
                </Button>
                <Button
                  variant="link"
                  size="sm"
                  className="p-0 text-muted-foreground"
                  onClick={() => setShowLabelModal(true)}
                  title="Customize node labels"
                >
                  <TagsIcon aria-hidden="true" />
                </Button>
                <FullscreenToggle
                  isFullscreen={isFullscreen}
                  onToggle={toggleFullscreen}
                  hintSignal={fullscreenHint}
                  hintId="fullscreen-hint-diagram"
                />
              </div>
            </CardHeader>
            {mapError && (
              <Alert
                variant="danger"
                className="m-2 mb-0"
                dismissible
                onClose={() => setMapError(null)}
              >
                {mapError}
              </Alert>
            )}
            {mapCarriedFrom && layoutType === 'grouped' && (
              <Alert variant="info" className="m-2 mb-0 text-sm">
                This map is arranged as in snapshot {mapCarriedFrom.snapshot} (
                {mapCarriedFrom.fileName}); devices new since then are grouped automatically. Your
                first change saves the arrangement for this capture.
              </Alert>
            )}
            {newDevices.length > 0 && layoutType === 'grouped' && (
              <Alert variant="info" className="m-2 mb-0 text-sm" data-testid="map-new-devices">
                <div className="flex flex-wrap items-center gap-2">
                  <span>
                    {plural(newDevices.length, 'device')} {newDevices.length === 1 ? 'is' : 'are'}{' '}
                    new since this map was arranged, placed in{' '}
                    {newDevices.length === 1 ? 'its' : 'their'} automatic group:
                  </span>
                  {newDevices.slice(0, NEW_DEVICES_SHOWN).map(n => (
                    <Button
                      variant="outline"
                      key={n.id}
                      size="sm"
                      className="py-0 px-2"
                      onClick={() => setSelectedNode(n)}
                      aria-label={`Open ${n.data.hostname || n.data.ip}`}
                    >
                      {n.data.hostname ? `${n.data.hostname} · ${n.data.ip}` : n.data.ip}
                    </Button>
                  ))}
                  {newDevices.length > NEW_DEVICES_SHOWN && (
                    <span className="text-muted-foreground">
                      and {newDevices.length - NEW_DEVICES_SHOWN} more
                    </span>
                  )}
                  {mapPermission.allowed && (
                    <Button
                      variant="link"
                      size="sm"
                      className="p-0 ml-auto"
                      onClick={() => editMap(mapEdits)}
                    >
                      Mark as placed
                    </Button>
                  )}
                </div>
              </Alert>
            )}
            {focus && (
              <div className="px-2 pt-2">
                <GraphFocusBar
                  focus={focus}
                  onChange={setFocus}
                  nodes={nodes}
                  shown={filteredNodes.length}
                  empty={focusEmpty}
                  routeHops={routeHops}
                />
              </div>
            )}
            {movedDevices > 0 && (
              <div
                className="flex items-center gap-4 px-2 pt-2 text-sm"
                data-testid="one-node-per-device"
              >
                <span className="text-muted-foreground">
                  {plural(movedDevices, 'device')} moved address during this capture
                  {oneNodePerDevice
                    ? ': each is drawn once, on its last address.'
                    : ', drawn on each address it used.'}
                </span>
                <Check
                  type="switch"
                  id="one-node-per-device"
                  label="One node per device"
                  checked={oneNodePerDevice}
                  onChange={e => setOneNodePerDevice(e.target.checked)}
                />
              </div>
            )}
            <CardContent className="p-0 network-diagram-graph-body">
              <NetworkGraph
                key={layoutType}
                onFitViewRepeated={() => setFullscreenHint(n => n + 1)}
                networkSegments={networkSegments}
                customPrivateRanges={customPrivateRanges}
                dnsNames={dnsNames}
                mapEdits={mapEdits}
                onGroupClick={
                  layoutType === 'grouped' ? id => setGroupsDialog({ focus: id }) : undefined
                }
                onMoveToGroup={mapPermission.allowed ? moveDevice : undefined}
                nodes={filteredNodes}
                edges={filteredEdges}
                hiddenNodesList={hiddenNodesList}
                crossEdges={crossEdges}
                onNodeClick={node => setSelectedNode(node)}
                layoutType={layoutType}
                onLayoutChange={setLayoutType}
                onFilterClick={() => setShowFilterModal(true)}
                activeFilterCount={activeFilterCount}
                edgeColorMode={edgeColorMode}
                edgeRouting={edgeRouting}
                highlightedNodes={highlightedNodes}
                activeInWindow={windowActive}
                animateTraffic={animateTraffic && axisMode === 'window'}
                packetFlights={replayFlights}
                bottomBar={
                  bounds && bounds.to > bounds.from && axisMode === 'packets' ? (
                    <PacketReplayBar
                      edges={filteredEdges}
                      bounds={bounds}
                      replay={replay}
                      onModeChange={setAxisMode}
                      offGraph={replayFlights?.offGraph ?? 0}
                    />
                  ) : bounds && bounds.to > bounds.from ? (
                    <TimeScrubber
                      onModeChange={setAxisMode}
                      edges={filteredEdges}
                      bounds={bounds}
                      window={timeWindow}
                      onWindowChange={setTimeWindow}
                      activeCount={windowActive ? windowActive.edgeIds.size : filteredEdges.length}
                      animate={animateTraffic}
                      onAnimateChange={setAnimateTraffic}
                      appearWhenSeen={appearWhenSeen}
                      onAppearWhenSeenChange={setAppearWhenSeen}
                      unseenStyle={unseenStyle}
                      onUnseenStyleChange={setUnseenStyle}
                    />
                  ) : undefined
                }
                deviceLinks={shownDeviceLinks}
              />
            </CardContent>
          </Card>
          {monitor?.belowGraph}
        </div>
      </div>

      {selectedNode && (
        <EntityDetailModal
          {...graphNodeEntity(selectedNode)}
          fileId={fileId}
          graphNode={selectedNode}
          graphEdges={edges}
          onNavigate={navigate}
          changeHighlight={
            monitorHighlights?.get(selectedNode.label ?? '') ??
            monitorHighlights?.get(selectedNode.data.ip ?? '') ??
            monitorHighlights?.get(selectedNode.data.mac ?? '')
          }
          onClose={() => setSelectedNode(null)}
          graphActions={
            <>
              <Button
                variant="outline"
                onClick={() => {
                  setFocus({ kind: 'hops', ids: [selectedNode.id], depth: 1 });
                  setSelectedNode(null);
                }}
              >
                <TargetIcon aria-hidden="true" className="mr-2" />
                Focus on this host
              </Button>
              {focus?.kind === 'hops' && !focus.ids.includes(selectedNode.id) && (
                <Button
                  variant="outline"
                  onClick={() => {
                    setFocus({ ...focus, ids: [...focus.ids, selectedNode.id] });
                    setSelectedNode(null);
                  }}
                >
                  <ExpandIcon aria-hidden="true" className="mr-2" />
                  Expand its neighbours
                </Button>
              )}
              {focus?.kind === 'hops' &&
                focus.ids.length === 1 &&
                focus.ids[0] !== selectedNode.id && (
                  <Button
                    variant="outline"
                    onClick={() => {
                      setFocus({ kind: 'path', from: focus.ids[0], to: selectedNode.id });
                      setSelectedNode(null);
                    }}
                  >
                    <SignpostIcon aria-hidden="true" className="mr-2" />
                    Route from the focus to here
                  </Button>
                )}
            </>
          }
        />
      )}

      {groupsDialog && (
        <NetworkMapGroupsModal
          tops={buildGroupTree(filteredNodes, {
            ...baseGrouping,
            deviceLinks: shownDeviceLinks,
            ...groupingEdits(mapEdits),
          })}
          edits={mapEdits}
          focus={groupsDialog.focus}
          canEdit={mapPermission.allowed}
          cannotEditReason={mapPermission.reason ?? undefined}
          onChange={editMap}
          onHide={() => setGroupsDialog(null)}
        />
      )}
      <Dialog
        open={confirmMapReset}
        onOpenChange={open => {
          if (!open) setConfirmMapReset(false);
        }}
      >
        <DialogContent aria-describedby={undefined}>
          <DialogHeader>
            <DialogTitle>Reset the network map?</DialogTitle>
          </DialogHeader>
          <div>
            Every device you moved goes back to its automatic group, for everyone who opens this
            capture. This can't be undone.
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setConfirmMapReset(false)}>
              Cancel
            </Button>
            <Button onClick={resetMap}>Reset map</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {showArrangements && (
        <MapArrangementsDrawer
          fileId={fileId}
          current={stampKnown(mapEdits)}
          canEdit={mapPermission.allowed}
          onApply={edits => editMap(edits)}
          onHide={() => setShowArrangements(false)}
        />
      )}

      <DownloadMapDialog
        open={confirmDownload}
        onDownload={downloadMap}
        onCancel={() => setConfirmDownload(false)}
      />

      <NodeLabelSettingsModal
        show={showLabelModal}
        onHide={() => setShowLabelModal(false)}
        container={graphCardRef.current ?? undefined}
      />

      <SideDrawer
        show={showFilterModal}
        onHide={() => setShowFilterModal(false)}
        title="Filters"
        titleId="nm-filter-drawer-title"
        badge={activeFilterCount}
        className="filter-drawer"
        container={graphCardRef.current ?? undefined}
        footer={
          <FilterDrawerFooter
            onClearAll={clearAllFilters}
            canClear={activeFilterCount > 0}
            onDone={() => setShowFilterModal(false)}
            doneLabel={`Show ${filteredEdges.length.toLocaleString()} connection${filteredEdges.length === 1 ? '' : 's'}`}
          />
        }
      >
        <NetworkControls
          embedded
          counts={filterCounts}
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
          activeGhostFilters={activeGhostFilters}
          onGhostFilterClick={toggleGhostFilter}
          onGhostFilterClear={() => setActiveGhostFilters([])}
          presentGhostFlags={presentGhostFlags}
          activeFilterCount={activeFilterCount}
          onClearAllFilters={clearAllFilters}
        />
      </SideDrawer>

      <Dialog
        open={showSignificanceModal}
        onOpenChange={open => {
          if (!open) setShowSignificanceModal(false);
        }}
      >
        <DialogContent aria-describedby={undefined}>
          <DialogHeader>
            <DialogTitle>How node significance is determined</DialogTitle>
          </DialogHeader>
          <div>
            <p className="text-muted-foreground text-sm mb-4">
              When a PCAP has more nodes than the current display limit, TracePcap ranks every host
              by a significance score and shows only the top-ranked ones. The score is a weighted
              sum of three signals:
            </p>
            <table className="data-table data-table-sm data-table-bordered mb-4">
              <thead>
                <tr>
                  <th>Signal</th>
                  <th style={{ width: 70 }}>Weight</th>
                  <th>What it measures</th>
                </tr>
              </thead>
              <tbody>
                <tr>
                  <td>
                    <ChartLineIcon className="mr-1 text-primary" aria-hidden="true" />
                    Traffic volume
                  </td>
                  <td>50%</td>
                  <td>Bytes transferred relative to the busiest node in the capture</td>
                </tr>
                <tr>
                  <td>
                    <ShieldAlertIcon className="mr-1 text-destructive" aria-hidden="true" />
                    Risk signals
                  </td>
                  <td>30%</td>
                  <td>
                    Whether any conversation involving this host has a flagged{' '}
                    <strong>flow risk</strong> (nDPI risk flags) or a <strong>custom rule</strong>{' '}
                    match
                  </td>
                </tr>
                <tr>
                  <td>
                    <NetworkIcon className="mr-1 text-success" aria-hidden="true" />
                    Connectivity
                  </td>
                  <td>20%</td>
                  <td>Number of distinct peers relative to the most-connected node</td>
                </tr>
              </tbody>
            </table>
          </div>
          <DialogFooter>
            <Button variant="secondary" onClick={() => setShowSignificanceModal(false)}>
              Close
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
};
