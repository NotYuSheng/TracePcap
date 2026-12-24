import { EscapableOverlayTrigger } from '@components/common/EscapableOverlayTrigger';
import { useState, useEffect, useRef, type ReactNode } from 'react';
import { PROTOCOL_COLORS, PROTOCOL_LABELS, DEFAULT_EDGE_COLOR } from '@/features/network/constants';
import { DEVICE_TYPES, deviceTypeLabel, deviceTypeColor, deviceTypeIcon } from '@/utils/deviceType';
import {
  getAppColor,
  getL7ProtocolColor,
  getCategoryColor,
  getTextColor,
  RISK_BADGE,
} from '@/utils/appColors';
import { PillSectionHeader } from '@components/common/PillSectionHeader/PillSectionHeader';
import { FilterPillCount } from '@components/common/SideDrawer';
import { Button } from '@/components/ui/button';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';
import './NetworkControls.css';

import { CHECK_BOX_CLASS } from '@components/common/Check';
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { CircleXIcon, FunnelIcon, InfoIcon, PaletteIcon, SearchIcon, TagIcon } from 'lucide-react';
import { Icon } from '@components/common/Icon';

function InfoPopover({ id, title, body }: { id: string; title: string; body: ReactNode }) {
  const popover = (
    <div id={id} style={{ maxWidth: '280px' }} className="popover-card">
      <div className="popover-card-title">{title}</div>
      <div className="popover-card-body text-sm">{body}</div>
    </div>
  );
  return (
    <EscapableOverlayTrigger trigger="click" placement="right" overlay={popover}>
      <Button
        variant="link"
        type="button"
        className="p-0 text-muted-foreground ml-1"
        style={{ lineHeight: 1 }}
        aria-label={`About ${title}`}
      >
        <InfoIcon style={{ fontSize: '0.8rem' }} aria-hidden="true" />
      </Button>
    </EscapableOverlayTrigger>
  );
}

/** Per-value counts for the network filter chips. Keys match the chip values. */
export interface NetworkFilterCounts {
  identities: Record<string, number>;
  legend: Record<string, number>;
  apps: Record<string, number>;
  l7Protocols: Record<string, number>;
  categories: Record<string, number>;
  riskTypes: Record<string, number>;
  customSigs: Record<string, number>;
  fileTypes: Record<string, number>;
  countries: Record<string, number>;
}

interface NetworkControlsProps {
  activeLegendProtocols: string[];
  onLegendProtocolClick: (key: string) => void;
  onLegendProtocolClear: () => void;
  presentEdgeLegendKeys: Set<string>;
  activeNodeFilters: string[];
  onNodeFilterClick: (key: string) => void;
  onNodeFilterClear: () => void;
  /** Canonical node-identity keys present in the graph (DeviceType values + 'L2_DEVICE'). */
  presentIdentities: Set<string>;
  ipFilter: string;
  onIpFilterChange: (value: string) => void;
  portFilter: string;
  onPortFilterChange: (value: string) => void;
  activeAppFilters: string[];
  onAppFilterClick: (app: string) => void;
  onAppFilterClear: () => void;
  presentAppNames: string[];
  activeL7Protocols: string[];
  onL7ProtocolClick: (proto: string) => void;
  onL7ProtocolClear: () => void;
  presentL7Protocols: string[];
  activeCategories: string[];
  onCategoryClick: (cat: string) => void;
  onCategoryClear: () => void;
  presentCategories: string[];
  activeRiskTypes: string[];
  onRiskTypeClick: (risk: string) => void;
  onRiskTypeClear: () => void;
  presentRiskTypes: string[];
  activeCustomSigs: string[];
  onCustomSigClick: (sig: string) => void;
  onCustomSigClear: () => void;
  presentCustomSigs: string[];
  activeFileTypes: string[];
  onFileTypeClick: (ft: string) => void;
  onFileTypeClear: () => void;
  presentFileTypes: string[];
  activeCountries: string[];
  onCountryClick: (code: string) => void;
  onCountryClear: () => void;
  presentCountries: string[];
  hasRisksOnly: boolean;
  onHasRisksOnlyChange: (val: boolean) => void;
  activeFilterCount: number;
  onClearAllFilters: () => void;
  activeNetLabels?: string[];
  onNetLabelClick?: (label: string) => void;
  onNetLabelClear?: () => void;
  presentNetLabels?: string[];
  activeGhostFilters?: string[];
  onGhostFilterClick?: (flag: string) => void;
  onGhostFilterClear?: () => void;
  presentGhostFlags?: Set<string>;
  /** Whether the panel starts collapsed. Defaults to false (expanded). */
  defaultCollapsed?: boolean;
  /** Rendered inside a filter drawer: no toggle, card or Clear button of its own. */
  embedded?: boolean;
  /** Counts shown on the chips: connections per value, devices per identity. */
  counts?: NetworkFilterCounts;
}

function edgeLegendLabel(key: string): string {
  return PROTOCOL_LABELS[key] ?? key;
}
function edgeLegendColor(key: string): string {
  return PROTOCOL_COLORS[key] ?? DEFAULT_EDGE_COLOR;
}
function countryFlag(code: string): string {
  return code
    .toUpperCase()
    .split('')
    .map(c => String.fromCodePoint(0x1f1e6 + c.charCodeAt(0) - 65))
    .join('');
}

export function NetworkControls({
  activeLegendProtocols,
  onLegendProtocolClick,
  onLegendProtocolClear,
  presentEdgeLegendKeys,
  activeNodeFilters,
  onNodeFilterClick,
  onNodeFilterClear,
  presentIdentities,
  ipFilter,
  onIpFilterChange,
  portFilter,
  onPortFilterChange,
  activeAppFilters,
  onAppFilterClick,
  onAppFilterClear,
  presentAppNames,
  activeL7Protocols,
  onL7ProtocolClick,
  onL7ProtocolClear,
  presentL7Protocols,
  activeCategories,
  onCategoryClick,
  onCategoryClear,
  presentCategories,
  activeRiskTypes,
  onRiskTypeClick,
  onRiskTypeClear,
  presentRiskTypes,
  activeCustomSigs,
  onCustomSigClick,
  onCustomSigClear,
  presentCustomSigs,
  activeFileTypes,
  onFileTypeClick,
  onFileTypeClear,
  presentFileTypes,
  activeCountries,
  onCountryClick,
  onCountryClear,
  presentCountries,
  hasRisksOnly,
  onHasRisksOnlyChange,
  activeFilterCount,
  onClearAllFilters,
  activeNetLabels = [],
  onNetLabelClick,
  onNetLabelClear,
  presentNetLabels = [],
  activeGhostFilters = [],
  onGhostFilterClick,
  onGhostFilterClear,
  presentGhostFlags = new Set(),
  defaultCollapsed = false,
  embedded = false,
  counts,
}: NetworkControlsProps) {
  const countOf = (facet: keyof NetworkFilterCounts, key: string) => counts?.[facet]?.[key];
  const [isOpen, setIsOpen] = useState(!defaultCollapsed);
  const [showColorInfo, setShowColorInfo] = useState(false);
  // This explainer is a hand-rolled overlay nested inside the filter modal, so Escape has to be
  // routed through the shared stack or it would close the filter modal along with it (#535).

  const [ipInput, setIpInput] = useState(ipFilter);
  const [portInput, setPortInput] = useState(portFilter);
  const ipDebounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const portDebounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    setIpInput(ipFilter);
  }, [ipFilter]);
  useEffect(() => {
    setPortInput(portFilter);
  }, [portFilter]);

  useEffect(() => {
    return () => {
      if (ipDebounceRef.current) clearTimeout(ipDebounceRef.current);
      if (portDebounceRef.current) clearTimeout(portDebounceRef.current);
    };
  }, []);

  const handleIpChange = (value: string) => {
    setIpInput(value);
    if (ipDebounceRef.current) clearTimeout(ipDebounceRef.current);
    ipDebounceRef.current = setTimeout(() => onIpFilterChange(value), 300);
  };

  const handlePortChange = (value: string) => {
    if (value && !/^\d+$/.test(value)) return;
    setPortInput(value);
    if (portDebounceRef.current) clearTimeout(portDebounceRef.current);
    portDebounceRef.current = setTimeout(() => onPortFilterChange(value), 300);
  };

  // One identity taxonomy: canonical keys in DEVICE_TYPES display order, then any custom
  // YAML-override values not in that list (appended, sorted) so nothing is dropped.
  const orderedIdentities = [
    ...DEVICE_TYPES.filter(dt => presentIdentities.has(dt)),
    ...Array.from(presentIdentities)
      .filter(k => !DEVICE_TYPES.includes(k))
      .sort(),
  ];
  const allNodeKeys = orderedIdentities.map(k => `id:${k}`);

  const legendPillClass = (isActive: boolean) =>
    `inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium whitespace-nowrap border-0 nc-legend-pill filter-pill${isActive ? ' active' : ''}`;

  const filterPillClass = (isActive: boolean) =>
    `inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium whitespace-nowrap border-0 filter-pill${isActive ? ' active' : ''}`;

  return (
    <>
      <div className="nc-filter-panel">
        {/* Toggle button */}
        <div className="flex items-center gap-2">
          {!embedded && (
            <Button variant="outline" size="sm" onClick={() => setIsOpen(o => !o)}>
              <FunnelIcon className="mr-1" aria-hidden="true" />
              Filters
              {activeFilterCount > 0 && (
                <Badge variant="primary" className="ml-2">
                  {activeFilterCount}
                </Badge>
              )}
              <Icon
                name={isOpen ? 'bi-chevron-up' : 'bi-chevron-down'}
                className="ml-2"
                aria-hidden="true"
              />
            </Button>
          )}
          <Button
            variant="link"
            size="sm"
            className="p-0 text-muted-foreground"
            onClick={() => setShowColorInfo(true)}
            title="How are node colours determined?"
          >
            <InfoIcon className="mr-1" aria-hidden="true" />
            Node colours
          </Button>
        </div>

        {/* Collapsible panel */}
        {(embedded || isOpen) && (
          <div
            className={
              embedded
                ? 'nc-embedded mt-2'
                : 'rounded-xl border bg-card text-card-foreground shadow-sm mt-2'
            }
          >
            <div className={embedded ? undefined : 'p-4'}>
              <div className="grid grid-cols-12 gap-4">
                {/* IP / Hostname */}
                <div className="col-span-12 md:col-span-3">
                  <label className="filter-section-label block mb-2">IP / Hostname</label>
                  <div className="tp-input-group tp-compact-search">
                    <span className="tp-input-group-text">
                      <SearchIcon aria-hidden="true" />
                    </span>
                    <Input
                      type="text"
                      placeholder="e.g. 192.168.1.1"
                      value={ipInput}
                      onChange={e => handleIpChange(e.target.value)}
                    />
                    {ipInput && (
                      <Button variant="outline" onClick={() => handleIpChange('')}>
                        ×
                      </Button>
                    )}
                  </div>
                </div>

                {/* Port */}
                <div className="col-span-12 md:col-span-2">
                  <label className="filter-section-label block mb-2">Port</label>
                  <div className="tp-input-group tp-compact-search">
                    <Input
                      type="text"
                      inputMode="numeric"
                      placeholder="e.g. 443"
                      value={portInput}
                      onChange={e => handlePortChange(e.target.value)}
                    />
                    {portInput && (
                      <Button variant="outline" onClick={() => handlePortChange('')}>
                        ×
                      </Button>
                    )}
                  </div>
                </div>

                {/* Has risks */}
                <div className="col-span-12 md:col-span-3 flex items-end">
                  <div className="flex items-center gap-2 mb-0">
                    <input
                      type="checkbox"
                      className={CHECK_BOX_CLASS}
                      id="ncHasRisks"
                      checked={hasRisksOnly}
                      onChange={e => onHasRisksOnlyChange(e.target.checked)}
                    />
                    <label
                      className="flex items-center gap-2 -label whitespace-nowrap"
                      style={{ fontSize: '0.8rem' }}
                      htmlFor="ncHasRisks"
                    >
                      Security risks only
                    </label>
                  </div>
                </div>

                {/* Ghost / Phantom Node Filters */}
                {presentGhostFlags.size > 0 && onGhostFilterClick && (
                  <div className="col-span-12">
                    <PillSectionHeader
                      label="Ghost Node Filters"
                      info={
                        <InfoPopover
                          id="nc-info-ghost"
                          title="Ghost Node Filters"
                          body={
                            <>
                              Hide phantom hosts that appear in the graph only because they were
                              scan targets or probe artefacts — never real communicating hosts.
                              <br />
                              <br />
                              <strong>No response</strong> — only ever appeared as a destination; no
                              replies observed (any protocol).
                              <br />
                              <strong>ARP no-reply</strong> — ARP request targets that never sent an
                              ARP reply.
                              <br />
                              <strong>ICMP unreachable</strong> — ICMP-probed hosts that never
                              responded.
                              <br />
                              <strong>TTL exceeded</strong> — intermediate hops that only appeared
                              by sending ICMP TTL-exceeded replies (traceroute artefacts).
                              <br />
                              <br />
                              Filters are off by default; enabling one hides matching nodes and
                              their edges.
                            </>
                          }
                        />
                      }
                      onSelectAll={() => {
                        const allFlags = [
                          'no-response',
                          'arp-no-reply',
                          'icmp-unreachable',
                          'ttl-exceeded',
                        ];
                        allFlags.forEach(f => {
                          if (presentGhostFlags.has(f) && !activeGhostFilters.includes(f))
                            onGhostFilterClick(f);
                        });
                      }}
                      onDeselectAll={onGhostFilterClear ?? (() => {})}
                    />
                    <div className="flex flex-wrap gap-1 mt-1">
                      {(
                        [
                          {
                            flag: 'no-response',
                            label: 'No response',
                            icon: 'bi-slash-circle',
                            color: '#e74c3c',
                          },
                          {
                            flag: 'arp-no-reply',
                            label: 'ARP no-reply',
                            icon: 'bi-broadcast',
                            color: '#e67e22',
                          },
                          {
                            flag: 'icmp-unreachable',
                            label: 'ICMP unreachable',
                            icon: 'bi-exclamation-octagon',
                            color: '#c0392b',
                          },
                          {
                            flag: 'ttl-exceeded',
                            label: 'TTL exceeded',
                            icon: 'bi-hourglass-split',
                            color: '#8e44ad',
                          },
                        ] as { flag: string; label: string; icon: string; color: string }[]
                      )
                        .filter(({ flag }) => presentGhostFlags.has(flag))
                        .map(({ flag, label, icon, color }) => {
                          const isActive = activeGhostFilters.includes(flag);
                          return (
                            <button
                              key={flag}
                              type="button"
                              className={filterPillClass(isActive)}
                              style={
                                isActive ? { backgroundColor: color, color: '#fff' } : undefined
                              }
                              onClick={() => onGhostFilterClick(flag)}
                              title={
                                isActive
                                  ? `Showing: ${label} nodes hidden`
                                  : `Click to hide ${label} nodes`
                              }
                            >
                              <Icon
                                name={icon}
                                style={{ fontSize: '0.75rem' }}
                                className="mr-1"
                                aria-hidden="true"
                              />
                              {label}
                            </button>
                          );
                        })}
                    </div>
                  </div>
                )}

                {/* Node Identity — one taxonomy (#499/#537): the adjudicated identity of each
                    node, no longer split into overlapping node-type + device-type lists. */}
                {presentIdentities.size > 0 && (
                  <div className="col-span-12">
                    <PillSectionHeader
                      label="Node Identity"
                      info={
                        <InfoPopover
                          id="nc-info-nodeidentity"
                          title="Node Identity"
                          body="Filter by each node's adjudicated identity — the single verdict on what a host is, combining measured service roles, hardware/OUI and behaviour. A human-confirmed identity wins; otherwise it is the machine's best classification."
                        />
                      }
                      onSelectAll={() =>
                        allNodeKeys.forEach(k => {
                          if (!activeNodeFilters.includes(k)) onNodeFilterClick(k);
                        })
                      }
                      onDeselectAll={onNodeFilterClear}
                    />
                    <div className="flex flex-wrap gap-1 mt-1">
                      {orderedIdentities.map(key => {
                        const fkey = `id:${key}`;
                        const isActive = activeNodeFilters.includes(fkey);
                        const color = deviceTypeColor(key);
                        return (
                          <button
                            key={fkey}
                            type="button"
                            className={legendPillClass(isActive)}
                            style={
                              isActive
                                ? { backgroundColor: color, color: getTextColor(color) }
                                : undefined
                            }
                            onClick={() => onNodeFilterClick(fkey)}
                          >
                            <span
                              className="nc-dot inline-block w-2.5 h-2.5 rounded-full border border-[rgb(0_0_0_/_15%)] shrink-0 mr-1"
                              style={{ background: color }}
                            />
                            {deviceTypeLabel(key)}
                            <FilterPillCount n={countOf('identities', key)} />
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}

                {/* Edge Protocols */}
                {presentEdgeLegendKeys.size > 0 && (
                  <div className="col-span-12">
                    <PillSectionHeader
                      label="Edge Protocols"
                      info={
                        <InfoPopover
                          id="nc-info-edgeprotocols"
                          title="Edge Protocols"
                          body="Filter edges (connections) by their transport protocol — TCP, UDP, or ICMP. Hiding a protocol removes all edges using it from the graph."
                        />
                      }
                      onSelectAll={() =>
                        presentEdgeLegendKeys.forEach(k => {
                          if (!activeLegendProtocols.includes(k)) onLegendProtocolClick(k);
                        })
                      }
                      onDeselectAll={onLegendProtocolClear}
                    />
                    <div className="flex flex-wrap gap-1 mt-1">
                      {Array.from(presentEdgeLegendKeys).map(key => {
                        const isActive = activeLegendProtocols.includes(key);
                        const color = edgeLegendColor(key);
                        return (
                          <button
                            key={key}
                            type="button"
                            className={legendPillClass(isActive)}
                            style={
                              isActive
                                ? { backgroundColor: color, color: getTextColor(color) }
                                : undefined
                            }
                            onClick={() => onLegendProtocolClick(key)}
                          >
                            <span
                              className="nc-dot inline-block w-2.5 h-2.5 rounded-full border border-[rgb(0_0_0_/_15%)] shrink-0 mr-1"
                              style={{ background: color }}
                            />
                            {edgeLegendLabel(key)}
                            <FilterPillCount n={countOf('legend', key)} />
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}

                {/* Dissected Protocols */}
                {presentL7Protocols.length > 0 && (
                  <div className="col-span-12">
                    <PillSectionHeader
                      label="Dissected Protocol"
                      info={
                        <InfoPopover
                          id="nc-info-l7protocol"
                          title="Dissected Protocol"
                          body="The deepest protocol Wireshark's tshark could decode in each flow, determined by its built-in deterministic dissectors (e.g. TLS, HTTP, DNS, QUIC). Select multiple to show any of them."
                        />
                      }
                      onSelectAll={() =>
                        presentL7Protocols.forEach(p => {
                          if (!activeL7Protocols.includes(p)) onL7ProtocolClick(p);
                        })
                      }
                      onDeselectAll={onL7ProtocolClear}
                    />
                    <div className="flex flex-wrap gap-1 mt-1">
                      {presentL7Protocols.map(proto => {
                        const isActive = activeL7Protocols.includes(proto);
                        const bg = getL7ProtocolColor(proto);
                        return (
                          <button
                            key={proto}
                            type="button"
                            className={filterPillClass(isActive)}
                            style={
                              isActive
                                ? { backgroundColor: bg, color: getTextColor(bg) }
                                : undefined
                            }
                            onClick={() => onL7ProtocolClick(proto)}
                          >
                            {proto}
                            <FilterPillCount n={countOf('l7Protocols', proto)} />
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}

                {/* Applications */}
                {presentAppNames.length > 0 && (
                  <div className="col-span-12">
                    <PillSectionHeader
                      label="Applications"
                      info={
                        <InfoPopover
                          id="nc-info-app"
                          title="Application"
                          body={
                            <>
                              Application or service identified by <strong>nDPI</strong> deep packet
                              inspection (e.g. YouTube, WhatsApp).{' '}
                              <strong>Detection accuracy may vary</strong> — treat results as
                              indicative, not definitive.
                              <br />
                              <a
                                href="/reference/protocols"
                                target="_blank"
                                rel="noopener noreferrer"
                              >
                                View protocol reference →
                              </a>
                            </>
                          }
                        />
                      }
                      onSelectAll={() =>
                        presentAppNames.forEach(a => {
                          if (!activeAppFilters.includes(a)) onAppFilterClick(a);
                        })
                      }
                      onDeselectAll={onAppFilterClear}
                    />
                    <div className="flex flex-wrap gap-1 mt-1 filter-pill-scroll">
                      {presentAppNames.map(app => {
                        const isActive = activeAppFilters.includes(app);
                        const bg = getAppColor(app);
                        return (
                          <button
                            key={app}
                            type="button"
                            className={filterPillClass(isActive)}
                            style={
                              isActive
                                ? { backgroundColor: bg, color: getTextColor(bg) }
                                : undefined
                            }
                            onClick={() => onAppFilterClick(app)}
                          >
                            {app}
                            <FilterPillCount n={countOf('apps', app)} />
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}

                {/* Categories */}
                {presentCategories.length > 0 && (
                  <div className="col-span-12">
                    <PillSectionHeader
                      label="Category"
                      info={
                        <InfoPopover
                          id="nc-info-cat"
                          title="Category"
                          body={
                            <>
                              Broad traffic category assigned by <strong>nDPI</strong> (e.g. Web,
                              Media, VPN). Select multiple to show any of them.
                            </>
                          }
                        />
                      }
                      onSelectAll={() =>
                        presentCategories.forEach(c => {
                          if (!activeCategories.includes(c)) onCategoryClick(c);
                        })
                      }
                      onDeselectAll={onCategoryClear}
                    />
                    <div className="flex flex-wrap gap-1 mt-1">
                      {presentCategories.map(cat => {
                        const isActive = activeCategories.includes(cat);
                        const bg = getCategoryColor(cat);
                        return (
                          <button
                            key={cat}
                            type="button"
                            className={filterPillClass(isActive)}
                            style={
                              isActive
                                ? { backgroundColor: bg, color: getTextColor(bg) }
                                : undefined
                            }
                            onClick={() => onCategoryClick(cat)}
                          >
                            {cat}
                            <FilterPillCount n={countOf('categories', cat)} />
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}

                {/* Risk Types */}
                {presentRiskTypes.length > 0 && (
                  <div className="col-span-12">
                    <PillSectionHeader
                      label="Risk Type"
                      info={
                        <InfoPopover
                          id="nc-info-risk"
                          title="Risk Type"
                          body={
                            <>
                              Filter by <strong>nDPI</strong> risk flags assigned to a conversation.
                              Examples: clear-text credentials, unsafe protocols, known malicious
                              signatures.
                            </>
                          }
                        />
                      }
                      onSelectAll={() =>
                        presentRiskTypes.forEach(r => {
                          if (!activeRiskTypes.includes(r)) onRiskTypeClick(r);
                        })
                      }
                      onDeselectAll={onRiskTypeClear}
                    />
                    <div className="flex flex-wrap gap-1 mt-1">
                      {presentRiskTypes.map(risk => {
                        const isActive = activeRiskTypes.includes(risk);
                        return (
                          <button
                            key={risk}
                            type="button"
                            className={filterPillClass(isActive)}
                            style={
                              isActive
                                ? { backgroundColor: RISK_BADGE.bg, color: RISK_BADGE.text }
                                : undefined
                            }
                            onClick={() => onRiskTypeClick(risk)}
                          >
                            {risk.replace(/_/g, ' ')}
                            <FilterPillCount n={countOf('riskTypes', risk)} />
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}

                {/* Custom Signatures */}
                {presentCustomSigs.length > 0 && (
                  <div className="col-span-12">
                    <PillSectionHeader
                      label="Custom Rules"
                      info={
                        <InfoPopover
                          id="nc-info-customrules"
                          title="Custom Rules"
                          body="Filter by your own custom detection rules defined in signatures.yml. Only rules that matched at least one conversation in this file are shown."
                        />
                      }
                      onSelectAll={() =>
                        presentCustomSigs.forEach(s => {
                          if (!activeCustomSigs.includes(s)) onCustomSigClick(s);
                        })
                      }
                      onDeselectAll={onCustomSigClear}
                    />
                    <div className="flex flex-wrap gap-1 mt-1">
                      {presentCustomSigs.map(sig => {
                        const isActive = activeCustomSigs.includes(sig);
                        const bg = getAppColor(sig);
                        return (
                          <button
                            key={sig}
                            type="button"
                            className={filterPillClass(isActive)}
                            style={
                              isActive
                                ? { backgroundColor: bg, color: getTextColor(bg) }
                                : undefined
                            }
                            onClick={() => onCustomSigClick(sig)}
                          >
                            {sig.replace(/_/g, ' ')}
                            <FilterPillCount n={countOf('customSigs', sig)} />
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}

                {/* File Types */}
                {presentFileTypes.length > 0 && (
                  <div className="col-span-12">
                    <PillSectionHeader
                      label="File Types"
                      info={
                        <InfoPopover
                          id="nc-info-filetypes"
                          title="File Types"
                          body="Shows only conversations containing at least one packet where a file signature (magic bytes) was detected in the payload — e.g. PDF, ZIP, PNG."
                        />
                      }
                      onSelectAll={() =>
                        presentFileTypes.forEach(f => {
                          if (!activeFileTypes.includes(f)) onFileTypeClick(f);
                        })
                      }
                      onDeselectAll={onFileTypeClear}
                    />
                    <div className="flex flex-wrap gap-1 mt-1">
                      {presentFileTypes.map(ft => {
                        const isActive = activeFileTypes.includes(ft);
                        const bg = getAppColor(ft);
                        return (
                          <button
                            key={ft}
                            type="button"
                            className={filterPillClass(isActive)}
                            style={
                              isActive
                                ? { backgroundColor: bg, color: getTextColor(bg) }
                                : undefined
                            }
                            onClick={() => onFileTypeClick(ft)}
                          >
                            {ft}
                            <FilterPillCount n={countOf('fileTypes', ft)} />
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}

                {/* Network Labels */}
                {presentNetLabels.length > 0 && onNetLabelClick && (
                  <div className="col-span-12">
                    <PillSectionHeader
                      label="Network Labels"
                      info={
                        <InfoPopover
                          id="nc-info-netlabels"
                          title="Network Labels"
                          body="Filter by your defined network segments (e.g. Office, DMZ). Only conversations where at least one endpoint falls within a labelled CIDR range are shown."
                        />
                      }
                      onSelectAll={() =>
                        presentNetLabels.forEach(l => {
                          if (!activeNetLabels.includes(l)) onNetLabelClick(l);
                        })
                      }
                      onDeselectAll={onNetLabelClear ?? (() => {})}
                    />
                    <div className="flex flex-wrap gap-1 mt-1">
                      {presentNetLabels.map(label => {
                        const isActive = activeNetLabels.includes(label);
                        return (
                          <button
                            key={label}
                            type="button"
                            className={filterPillClass(isActive)}
                            style={
                              isActive ? { backgroundColor: '#198754', color: '#fff' } : undefined
                            }
                            onClick={() => onNetLabelClick(label)}
                          >
                            <TagIcon className="mr-1" aria-hidden="true" />
                            {label}
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}

                {/* Countries */}
                {presentCountries.length > 0 && (
                  <div className="col-span-12">
                    <PillSectionHeader
                      label="Country"
                      info={
                        <InfoPopover
                          id="nc-info-country"
                          title="Country filter"
                          body="Filter by the country of external IP addresses (source or destination). Based on ip-api.com geolocation data."
                        />
                      }
                      onSelectAll={() =>
                        presentCountries.forEach(c => {
                          if (!activeCountries.includes(c)) onCountryClick(c);
                        })
                      }
                      onDeselectAll={onCountryClear}
                    />
                    <div className="flex flex-wrap gap-1 mt-1">
                      {presentCountries.map(code => {
                        const isActive = activeCountries.includes(code);
                        return (
                          <button
                            key={code}
                            type="button"
                            className={filterPillClass(isActive)}
                            style={
                              isActive
                                ? {
                                    backgroundColor: 'var(--primary)',
                                    color: 'var(--primary-foreground)',
                                  }
                                : undefined
                            }
                            onClick={() => onCountryClick(code)}
                          >
                            {countryFlag(code)} {code}
                            <FilterPillCount n={countOf('countries', code)} />
                          </button>
                        );
                      })}
                    </div>
                  </div>
                )}
              </div>

              {!embedded && activeFilterCount > 0 && (
                <div className="mt-4 pt-2 border-t">
                  <Button variant="outline" size="sm" onClick={onClearAllFilters}>
                    <CircleXIcon className="mr-1" aria-hidden="true" />
                    Clear filters
                  </Button>
                </div>
              )}
            </div>
          </div>
        )}
      </div>

      {/* Node colour priority: an explainer, so a centred dialog. */}
      <Dialog open={showColorInfo} onOpenChange={open => !open && setShowColorInfo(false)}>
        <DialogContent
          className="max-h-[90vh] overflow-y-auto sm:max-w-lg"
          aria-describedby={undefined}
        >
          <DialogHeader>
            <DialogTitle className="flex items-center gap-2">
              <PaletteIcon aria-hidden="true" />
              Node Colour Priority
            </DialogTitle>
          </DialogHeader>
          <div>
            <p className="text-muted-foreground text-sm mb-4">
              A node's colour and icon are its <strong>Identity</strong>: what the host is, as
              decided from all its evidence, or as you set it. The same identity looks the same in
              the graph, its legend, the host details and the filters.
            </p>
            <ul className="pl-4" style={{ lineHeight: '2' }}>
              <li>
                {(
                  ['ROUTER', 'LAPTOP_DESKTOP', 'MOBILE', 'IOT', 'WEB_SERVER', 'DNS_SERVER'] as const
                ).map(dt => (
                  <Badge
                    key={dt}
                    className="mr-2"
                    style={{ backgroundColor: deviceTypeColor(dt), color: '#fff' }}
                  >
                    <Icon name={deviceTypeIcon(dt)} aria-hidden="true" className="mr-1" />
                    {deviceTypeLabel(dt)}
                  </Badge>
                ))}
              </li>
              <li>
                <strong>Services</strong>: a small badge on the node's rim shows a service it was
                seen running (DNS, web, API, TLS). A laptop answering DNS is still a laptop; to
                change what a host is, open it and override its Identity.
              </li>
              <li>
                <strong>A dashed amber ring</strong> means the evidence pointed more than one way,
                so the identity is a best guess.
              </li>
            </ul>
          </div>
        </DialogContent>
      </Dialog>
    </>
  );
}
