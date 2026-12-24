import { RuleScopeTag } from '@/features/detectionRules/RuleScopeTag';
import { EscapableOverlayTrigger } from '@components/common/EscapableOverlayTrigger';
import { InfoPopover as SharedInfoPopover } from '@components/common/InfoPopover';
import React, { useState, useEffect, useRef } from 'react';
import { PillSectionHeader } from '@components/common/PillSectionHeader/PillSectionHeader';
import { Badge, Button, Form, Popover } from '@govtechsg/sgds-react';
import { SideDrawer, FilterDrawerFooter, FilterPillCount } from '@components/common/SideDrawer';
import type { AttackOption, ConversationFacetCounts, ConversationFilters } from '@/features/conversation/types';
import { CONNECTION_OUTCOMES, CONNECTION_OUTCOME_LABELS } from '@/features/conversation/connectionOutcome';
import {
  getAppColor,
  getCategoryColor,
  getL7ProtocolColor,
  getTextColor,
  getSeverityColor,
  RISK_BADGE,
  IDS_BADGE,
} from '@/utils/appColors';
import { getProtocolColor } from '@/features/network/constants';
import { deviceTypeLabel, deviceTypeColor } from '@/utils/deviceType';
import './ConversationFilterPanel.css';

interface ProtocolStat {
  protocol: string;
  count: number;
}
interface AppStat {
  name: string;
}
interface CategoryStat {
  category: string;
}

/** Apps offered as quick chips; the rest are under More filters. */
const QUICK_APPS = 4;

interface ConversationFilterPanelProps {
  filters: ConversationFilters;
  onFiltersChange: (update: Partial<ConversationFilters>) => void;
  onClearAll: () => void;
  protocols: ProtocolStat[];
  l7Protocols: string[];
  apps: AppStat[];
  categories: CategoryStat[];
  fileTypes: string[];
  riskTypes: string[];
  customSignatureOptions: string[];
  suricataAlertOptions: string[];
  /** The ATT&CK tactics and techniques this capture's alerts carry (#1480); absent hides the section. */
  attackOptions?: AttackOption[];
  signatureSeverities?: Record<string, string>;
  /** Rule name → scope, shown in each pill (#925 phase 3). */
  signatureScopes?: Record<string, string>;
  countryOptions: string[];
  presentDeviceTypes?: string[];
  activeFilterCount: number;
  /** Conversations matching the current filters, shown on the drawer's close button. */
  matchCount?: number;
  /** Conversations per filter value, shown on each chip. */
  facetCounts?: ConversationFacetCounts | null;
  defaultOpen?: boolean;
}


function InfoPopover({ id, title, body }: { id: string; title: string; body: React.ReactNode }) {
  const popover = (
    <Popover id={id} style={{ maxWidth: '280px' }}>
      <Popover.Header>{title}</Popover.Header>
      <Popover.Body className="small">{body}</Popover.Body>
    </Popover>
  );
  return (
    <EscapableOverlayTrigger trigger="click" placement="right" overlay={popover}>
      <Button
        type="button"
        variant="link"
        className="p-0 text-muted ms-1"
        style={{ lineHeight: 1 }}
        aria-label={`About ${title}`}
      >
        <i className="bi bi-info-circle" style={{ fontSize: '0.8rem' }}></i>
      </Button>
    </EscapableOverlayTrigger>
  );
}

/** The ATT&CK section's explainer, in the shared InfoPopover's form (kind, source, docs link). */
function AttackFilterInfo() {
  const popover = (
    <SharedInfoPopover
      id="info-attack"
      kind="How it works"
      title="MITRE ATT&CK"
      source="the IDS rules' tags and your detection rules"
      docs="features/mitre-attack"
    >
      <p className="mb-2">
        Shows the conversations whose IDS alerts are tagged with the tactic or technique: by the
        rule&apos;s own ATT&amp;CK metadata, or by its class for a tactic. Your detection rules that
        name a tactic add the conversations they matched. A technique takes its sub-techniques.
      </p>
      <p className="mb-0">
        Only what this capture carries is listed, with how many alerts carry it, and how many
        conversations your rules matched.
      </p>
    </SharedInfoPopover>
  );
  return (
    <EscapableOverlayTrigger trigger="click" placement="right" overlay={popover}>
      <Button type="button" variant="link" className="p-0 text-muted ms-1" style={{ lineHeight: 1 }} aria-label="About MITRE ATT&CK">
        <i className="bi bi-info-circle" aria-hidden="true" style={{ fontSize: '0.8rem' }} />
      </Button>
    </EscapableOverlayTrigger>
  );
}

function countryFlag(code: string): string {
  return code
    .toUpperCase()
    .split('')
    .map(c => String.fromCodePoint(0x1f1e6 + c.charCodeAt(0) - 65))
    .join('');
}

export function ConversationFilterPanel({
  filters,
  onFiltersChange,
  onClearAll,
  protocols,
  l7Protocols,
  apps,
  categories,
  fileTypes,
  riskTypes,
  customSignatureOptions,
  suricataAlertOptions,
  attackOptions = [],
  signatureSeverities = {},
  signatureScopes = {},
  countryOptions,
  presentDeviceTypes,
  activeFilterCount,
  matchCount,
  facetCounts,
  defaultOpen = false,
}: ConversationFilterPanelProps) {
  const countOf = (facet: Exclude<keyof ConversationFacetCounts, 'fragmented'>, key: string) =>
    facetCounts?.[facet]?.[key];
  const [isOpen, setIsOpen] = useState(defaultOpen);
  const [ipInput, setIpInput] = useState(filters.ip);
  const [portInput, setPortInput] = useState(filters.port);
  const [payloadInput, setPayloadInput] = useState(filters.payloadContains);
  const [idsSearch, setIdsSearch] = useState('');
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const portDebounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const payloadDebounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    setIpInput(filters.ip);
  }, [filters.ip]);
  useEffect(() => {
    setPortInput(filters.port);
  }, [filters.port]);
  useEffect(() => {
    setPayloadInput(filters.payloadContains);
  }, [filters.payloadContains]);
  // Clear the IDS search box when the alert option source changes (e.g. switching files),
  // otherwise a stale query can silently hide all options for the new dataset.
  useEffect(() => {
    setIdsSearch('');
  }, [suricataAlertOptions]);

  const handleIpChange = (value: string) => {
    setIpInput(value);
    if (debounceRef.current) clearTimeout(debounceRef.current);
    debounceRef.current = setTimeout(() => onFiltersChange({ ip: value }), 300);
  };

  const handlePortChange = (value: string) => {
    if (value && !/^\d+$/.test(value)) return; // digits only
    setPortInput(value);
    if (portDebounceRef.current) clearTimeout(portDebounceRef.current);
    portDebounceRef.current = setTimeout(() => onFiltersChange({ port: value }), 300);
  };

  const handlePayloadChange = (value: string) => {
    setPayloadInput(value);
    if (payloadDebounceRef.current) clearTimeout(payloadDebounceRef.current);
    payloadDebounceRef.current = setTimeout(() => onFiltersChange({ payloadContains: value }), 300);
  };

  const toggle = <K extends keyof ConversationFilters>(
    key: K,
    value: string,
    current: string[]
  ) => {
    const next = current.includes(value) ? current.filter(v => v !== value) : [...current, value];
    onFiltersChange({ [key]: next } as Partial<ConversationFilters>);
  };

  return (
    <div className="conversation-filter-panel mb-3">
      {/* Quick filters, always in view: search by address, flagged only, the busiest apps.
          Everything else is under More filters. */}
      <div className="cfp-quick">
        <Form.Control
          type="search"
          size="sm"
          className="cfp-search"
          placeholder="Search by IP address"
          aria-label="Search conversations by IP address"
          value={ipInput}
          onChange={e => handleIpChange(e.target.value)}
        />
        <div role="group" aria-label="Quick filters" className="d-flex flex-wrap gap-2">
          <button
            type="button"
            className={`cfp-chip${activeFilterCount === 0 ? ' active' : ''}`}
            aria-pressed={activeFilterCount === 0}
            onClick={onClearAll}
          >
            All
          </button>
          <button
            type="button"
            className={`cfp-chip${filters.hasRisks ? ' active' : ''}`}
            aria-pressed={filters.hasRisks}
            onClick={() => onFiltersChange({ hasRisks: !filters.hasRisks })}
          >
            <i className="bi bi-flag-fill me-1" aria-hidden="true" />
            Flagged
          </button>
          {apps.slice(0, QUICK_APPS).map(a => (
            <button
              key={a.name}
              type="button"
              className={`cfp-chip${filters.apps.includes(a.name) ? ' active' : ''}`}
              aria-pressed={filters.apps.includes(a.name)}
              onClick={() => toggle('apps', a.name, filters.apps)}
            >
              {a.name}
            </button>
          ))}
        </div>
      </div>

      {/* Toggle button */}
      <div className="d-flex align-items-center gap-2">
        <Button
          size="sm"
          variant="outline-secondary"
          onClick={() => setIsOpen(true)}
          aria-haspopup="dialog"
        >
          <i className="bi bi-funnel me-1"></i>
          More filters
          {activeFilterCount > 0 && (
            <Badge bg="primary" className="ms-2">{activeFilterCount}</Badge>
          )}
        </Button>
        {/* Exact src → dst pair (#471). Only deep links set it, and no input in the panel edits it,
            so it's shown here (always visible) with its own remove button. Otherwise it would
            silently narrow the table. */}
        {(filters.srcIp || filters.dstIp) && (
          <Badge bg="light" text="dark" className="border d-inline-flex align-items-center gap-1 font-monospace">
            <i className="bi bi-arrow-right-circle" aria-hidden="true"></i>
            {filters.srcIp || 'any'} → {filters.dstIp || 'any'}
            <button
              type="button"
              className="btn btn-link btn-sm p-0 ms-1 text-secondary"
              aria-label="Remove source → destination filter"
              onClick={() => onFiltersChange({ srcIp: '', dstIp: '' })}
            >
              <i className="bi bi-x" aria-hidden="true"></i>
            </button>
          </Badge>
        )}
      </div>

      {/* More filters: a right-side drawer. Filters apply as you pick them; the footer
          button just closes it, showing how many conversations are left. */}
      <SideDrawer
        show={isOpen}
        onHide={() => setIsOpen(false)}
        title="Filters"
        titleId="filter-drawer-title"
        badge={activeFilterCount}
        className="filter-drawer"
        footer={
          <FilterDrawerFooter
            onClearAll={onClearAll}
            canClear={activeFilterCount > 0}
            onDone={() => setIsOpen(false)}
            doneLabel={
              matchCount === undefined
                ? 'Done'
                : `Show ${matchCount.toLocaleString()} conversation${matchCount === 1 ? '' : 's'}`
            }
          />
        }
      >
            <div className="row g-3">
              {/* IP / Hostname */}
              <div className="col-md-4">
                <label className="filter-section-label d-inline-flex align-items-center mb-2">
                  IP / Hostname
                  <InfoPopover
                    id="info-ip"
                    title="IP / Hostname filter"
                    body="Matches conversations where the source IP, destination IP, or hostname contains this text (case-insensitive)."
                  />
                </label>
                <div className="input-group input-group-sm tp-compact-search">
                  <span className="input-group-text">
                    <i className="bi bi-search"></i>
                  </span>
                  <Form.Control
                    type="text"
                    placeholder="e.g. 192.168.1.1"
                    value={ipInput}
                    onChange={e => handleIpChange(e.target.value)}
                  />
                  {ipInput && (
                    <Button
                      variant="outline-secondary"
                      onClick={() => handleIpChange('')}
                    >
                      ×
                    </Button>
                  )}
                </div>
              </div>

              {/* Port */}
              <div className="col-md-2">
                <label className="filter-section-label d-inline-flex align-items-center mb-2">
                  Port
                  <InfoPopover
                    id="info-port"
                    title="Port filter"
                    body="Filters to conversations where either the source or destination port exactly matches the entered number."
                  />
                </label>
                <div className="input-group input-group-sm tp-compact-search">
                  <Form.Control
                    type="text"
                    inputMode="numeric"
                    placeholder="e.g. 443"
                    value={portInput}
                    onChange={e => handlePortChange(e.target.value)}
                  />
                  {portInput && (
                    <Button
                      variant="outline-secondary"
                      onClick={() => handlePortChange('')}
                    >
                      ×
                    </Button>
                  )}
                </div>
              </div>

              {/* Payload contains */}
              <div className="col-md-4">
                <label className="filter-section-label d-inline-flex align-items-center mb-2">
                  Payload contains
                  <InfoPopover
                    id="info-payload"
                    title="Payload contains"
                    body={
                      <>
                        Matches conversations where any packet payload contains this byte pattern.
                        Accepts <strong>ASCII strings</strong> (e.g. <code>GET /admin</code>),{' '}
                        <strong>hex with 0x prefix</strong> (e.g. <code>0x474554</code>), or{' '}
                        <strong>space-separated hex bytes</strong> (e.g. <code>47 45 54</code>).
                      </>
                    }
                  />
                </label>
                <div className="input-group input-group-sm tp-compact-search">
                  <span className="input-group-text">
                    <i className="bi bi-search"></i>
                  </span>
                  <Form.Control
                    type="text"
                    placeholder="e.g. GET /admin or 0x474554"
                    value={payloadInput}
                    onChange={e => handlePayloadChange(e.target.value)}
                  />
                  {payloadInput && (
                    <Button
                      variant="outline-secondary"
                      onClick={() => handlePayloadChange('')}
                    >
                      ×
                    </Button>
                  )}
                </div>
              </div>

              {/* Security risks toggle */}
              <div className="col-md-2 d-flex align-items-end">
                <div className="form-check mb-0">
                  <input
                    type="checkbox"
                    className="form-check-input"
                    id="hasRisksCheck"
                    checked={filters.hasRisks}
                    onChange={e => onFiltersChange({ hasRisks: e.target.checked })}
                  />
                  <label
                    className="form-check-label d-inline-flex align-items-center text-nowrap"
                    style={{ fontSize: '0.8rem' }}
                    htmlFor="hasRisksCheck"
                  >
                    Security risks only
                    <InfoPopover
                      id="info-risks"
                      title="Security risks"
                      body="Shows only conversations flagged with at least one nDPI risk indicator, such as unsafe protocols, clear-text credentials, or suspicious traffic patterns."
                    />
                  </label>
                </div>
              </div>

              {/* Protocol pills */}
              {protocols.length > 0 && (
                <div className="col-12">
                  <PillSectionHeader
                    label="Protocol"
                    info={
                      <InfoPopover
                        id="info-protocol"
                        title="Protocol"
                        body="The protocol carried by each IP packet, determined by the Protocol field in the IP header — no heuristics involved (e.g. TCP, UDP, ICMP, OSPF, GRE). Select multiple to show any of them."
                      />
                    }
                    onSelectAll={() =>
                      onFiltersChange({ protocols: protocols.map(p => p.protocol) })
                    }
                    onDeselectAll={() => onFiltersChange({ protocols: [] })}
                  />
                  <div className="d-flex flex-wrap gap-1">
                    {protocols.map(({ protocol }) => {
                      const isActive = filters.protocols.includes(protocol);
                      const bg = getProtocolColor(protocol);
                      return (
                        <button
                          key={protocol}
                          type="button"
                          className={`badge rounded-pill border-0 filter-pill ${isActive ? 'active' : ''}`}
                          style={
                            isActive ? { backgroundColor: bg, color: getTextColor(bg) } : undefined
                          }
                          onClick={() => toggle('protocols', protocol, filters.protocols)}
                        >
                          {protocol}
                          <FilterPillCount n={countOf('protocols', protocol)} />
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Dissected Protocol pills */}
              {l7Protocols.length > 0 && (
                <div className="col-12">
                  <PillSectionHeader
                    label="Dissected Protocol"
                    info={
                      <InfoPopover
                        id="info-l7protocol"
                        title="Dissected Protocol"
                        body="The deepest protocol Wireshark's tshark could decode in each flow, determined by its built-in deterministic dissectors (e.g. TLS, HTTP, DNS, QUIC). Select multiple to show any of them."
                      />
                    }
                    onSelectAll={() => onFiltersChange({ l7Protocols })}
                    onDeselectAll={() => onFiltersChange({ l7Protocols: [] })}
                  />
                  <div className="d-flex flex-wrap gap-1">
                    {l7Protocols.map(proto => {
                      const isActive = filters.l7Protocols.includes(proto);
                      const bg = getL7ProtocolColor(proto);
                      return (
                        <button
                          key={proto}
                          type="button"
                          className={`badge rounded-pill border-0 filter-pill ${isActive ? 'active' : ''}`}
                          style={
                            isActive ? { backgroundColor: bg, color: getTextColor(bg) } : undefined
                          }
                          onClick={() => toggle('l7Protocols', proto, filters.l7Protocols)}
                        >
                          {proto}
                          <FilterPillCount n={countOf('l7Protocols', proto.toUpperCase())} />
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Application pills */}
              {apps.length > 0 && (
                <div className="col-12">
                  <PillSectionHeader
                    label="Application"
                    info={
                      <InfoPopover
                        id="info-app"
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
                    onSelectAll={() => onFiltersChange({ apps: apps.map(a => a.name) })}
                    onDeselectAll={() => onFiltersChange({ apps: [] })}
                  />
                  <div className="d-flex flex-wrap gap-1 filter-pill-scroll">
                    {apps.map(({ name }) => {
                      const isActive = filters.apps.includes(name);
                      const bg = getAppColor(name);
                      return (
                        <button
                          key={name}
                          type="button"
                          className={`badge rounded-pill border-0 filter-pill ${isActive ? 'active' : ''}`}
                          style={
                            isActive ? { backgroundColor: bg, color: getTextColor(bg) } : undefined
                          }
                          onClick={() => toggle('apps', name, filters.apps)}
                        >
                          {name}
                          <FilterPillCount n={countOf('apps', name)} />
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Category pills */}
              {categories.length > 0 && (
                <div className="col-12">
                  <PillSectionHeader
                    label="Category"
                    info={
                      <InfoPopover
                        id="info-category"
                        title="Category"
                        body="Broad traffic category assigned by nDPI (e.g. Web, Media, VPN). Select multiple to show any of them."
                      />
                    }
                    onSelectAll={() =>
                      onFiltersChange({ categories: categories.map(c => c.category) })
                    }
                    onDeselectAll={() => onFiltersChange({ categories: [] })}
                  />
                  <div className="d-flex flex-wrap gap-1">
                    {categories.map(({ category }) => {
                      const isActive = filters.categories.includes(category);
                      const bg = getCategoryColor(category);
                      return (
                        <button
                          key={category}
                          type="button"
                          className={`badge rounded-pill border-0 filter-pill ${isActive ? 'active' : ''}`}
                          style={
                            isActive ? { backgroundColor: bg, color: getTextColor(bg) } : undefined
                          }
                          onClick={() => toggle('categories', category, filters.categories)}
                        >
                          {category}
                          <FilterPillCount n={countOf('categories', category)} />
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Connection outcome pills (#1233): shown once the capture has any. Captures analysed
                  before outcomes existed have only UNKNOWN, so the section stays hidden for them. */}
              {Object.keys(facetCounts?.outcomes ?? {}).some(k => k !== 'UNKNOWN') && (
                <div className="col-12">
                  <PillSectionHeader
                    label="Connection outcome"
                    info={
                      <InfoPopover
                        id="info-connection-outcome"
                        title="Connection outcome"
                        body="How each TCP connection went, read from its handshake. No answer: the SYNs got no reply. Refused: the server sent a reset instead. Many unanswered or refused connections from one host usually mean a scan; one host retrying a silent server can be a dead C2 server. Unknown: not TCP, or the capture started mid-connection."
                      />
                    }
                    onSelectAll={() => onFiltersChange({ outcomes: [...CONNECTION_OUTCOMES] })}
                    onDeselectAll={() => onFiltersChange({ outcomes: [] })}
                  />
                  <div className="d-flex flex-wrap gap-1">
                    {CONNECTION_OUTCOMES.filter(o => countOf('outcomes', o)).map(o => {
                      const active = filters.outcomes ?? [];
                      const isActive = active.includes(o);
                      return (
                        <button
                          key={o}
                          type="button"
                          className={`badge rounded-pill border-0 filter-pill ${isActive ? 'active' : ''}`}
                          aria-pressed={isActive}
                          onClick={() =>
                            onFiltersChange({
                              outcomes: isActive ? active.filter(x => x !== o) : [...active, o],
                            })
                          }
                        >
                          {CONNECTION_OUTCOME_LABELS[o]}
                          <FilterPillCount n={countOf('outcomes', o)} />
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Fragmented traffic (#345): shown when the capture has any, or while it's on (a shared link). */}
              {((facetCounts?.fragmented ?? 0) > 0 || filters.fragmented) && (
                <div className="col-12">
                  <PillSectionHeader
                    label="IP fragmentation"
                    info={
                      <InfoPopover
                        id="info-fragmented"
                        title="Fragmented traffic"
                        body="Conversations whose packets were split into IP fragments on the way. Fragmentation can be used to slip past IDS signatures or probe a firewall; lots of it from ordinary traffic usually means an MTU mismatch on a link. The count is the fragments the packets arrived in."
                      />
                    }
                  />
                  <div className="d-flex flex-wrap gap-1">
                    <button
                      type="button"
                      className={`badge rounded-pill border-0 filter-pill ${filters.fragmented ? 'active' : ''}`}
                      aria-pressed={!!filters.fragmented}
                      onClick={() => onFiltersChange({ fragmented: !filters.fragmented })}
                    >
                      Fragmented
                      <FilterPillCount n={facetCounts?.fragmented ?? 0} />
                    </button>
                  </div>
                </div>
              )}

              {/* File type pills */}
              {fileTypes.length > 0 && (
                <div className="col-12">
                  <PillSectionHeader
                    label="File Types"
                    info={
                      <InfoPopover
                        id="info-filetypes"
                        title="File Types"
                        body="Shows only conversations containing at least one packet where a file signature (magic bytes) was detected in the payload — e.g. PDF, ZIP, PNG."
                      />
                    }
                    onSelectAll={() => onFiltersChange({ fileTypes })}
                    onDeselectAll={() => onFiltersChange({ fileTypes: [] })}
                  />
                  <div className="d-flex flex-wrap gap-1">
                    {fileTypes.map(ft => {
                      const isActive = filters.fileTypes.includes(ft);
                      const bg = getAppColor(ft);
                      return (
                        <button
                          key={ft}
                          type="button"
                          className={`badge rounded-pill border-0 filter-pill ${isActive ? 'active' : ''}`}
                          style={
                            isActive ? { backgroundColor: bg, color: getTextColor(bg) } : undefined
                          }
                          onClick={() => toggle('fileTypes', ft, filters.fileTypes)}
                        >
                          {ft}
                          <FilterPillCount n={countOf('fileTypes', ft)} />
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Risk type pills */}
              {riskTypes.length > 0 && (
                <div className="col-12">
                  <PillSectionHeader
                    label="Risk Type"
                    info={
                      <InfoPopover
                        id="info-risktype"
                        title="Risk Type"
                        body="Filter by nDPI risk flags assigned to a conversation. Examples: clear-text credentials, unsafe protocols, known malicious signatures."
                      />
                    }
                    onSelectAll={() => onFiltersChange({ riskTypes })}
                    onDeselectAll={() => onFiltersChange({ riskTypes: [] })}
                  />
                  <div className="d-flex flex-wrap gap-1">
                    {riskTypes.map(rt => {
                      const isActive = filters.riskTypes.includes(rt);
                      return (
                        <button
                          key={rt}
                          type="button"
                          className={`badge rounded-pill border-0 filter-pill ${isActive ? 'active' : ''}`}
                          style={
                            isActive
                              ? { backgroundColor: RISK_BADGE.bg, color: RISK_BADGE.text }
                              : undefined
                          }
                          onClick={() => toggle('riskTypes', rt, filters.riskTypes)}
                        >
                          {rt.replace(/_/g, ' ')}
                          <FilterPillCount n={countOf('riskTypes', rt)} />
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Custom signature rule pills */}
              {customSignatureOptions.length > 0 && (
                <div className="col-12">
                  <PillSectionHeader
                    label="Custom Rules"
                    info={
                      <InfoPopover
                        id="info-customrules"
                        title="Custom Rules"
                        body="Filter by your own custom detection rules defined in signatures.yml. Only rules that matched at least one conversation in this file are shown."
                      />
                    }
                    onSelectAll={() =>
                      onFiltersChange({ customSignatures: customSignatureOptions })
                    }
                    onDeselectAll={() => onFiltersChange({ customSignatures: [] })}
                  />
                  <div className="d-flex flex-wrap gap-1 mb-2">
                    {customSignatureOptions.map(rule => {
                      const isActive = filters.customSignatures.includes(rule);
                      const { bg, text } = getSeverityColor(signatureSeverities[rule]);
                      return (
                        <button
                          key={rule}
                          type="button"
                          className={`badge rounded-pill border-0 filter-pill ${isActive ? 'active' : ''}`}
                          style={isActive ? { backgroundColor: bg, color: text } : undefined}
                          onClick={() => toggle('customSignatures', rule, filters.customSignatures)}
                        >
                          {rule.replace(/_/g, ' ')}
                          <RuleScopeTag scope={signatureScopes[rule]} />
                          <FilterPillCount n={countOf('customSignatures', rule)} />
                        </button>
                      );
                    })}
                  </div>
                  <div
                    className="d-flex flex-wrap gap-2 align-items-center"
                    style={{ fontSize: '0.75rem', color: '#6c757d' }}
                  >
                    <span>Severity:</span>
                    {(
                      [
                        ['critical', '#dc3545', '#fff'],
                        ['high', '#fd7e14', '#fff'],
                        ['medium', '#f0c040', '#212529'],
                        ['low', '#6f42c1', '#fff'],
                      ] as const
                    ).map(([label, bg, text]) => {
                      const rulesOfSeverity = customSignatureOptions.filter(
                        r => (signatureSeverities[r] ?? 'low').toLowerCase() === label
                      );
                      if (rulesOfSeverity.length === 0) return null;
                      const allSelected = rulesOfSeverity.every(r =>
                        filters.customSignatures.includes(r)
                      );
                      const handleClick = () => {
                        if (allSelected) {
                          onFiltersChange({
                            customSignatures: filters.customSignatures.filter(
                              r => !rulesOfSeverity.includes(r)
                            ),
                          });
                        } else {
                          const next = [
                            ...new Set([...filters.customSignatures, ...rulesOfSeverity]),
                          ];
                          onFiltersChange({ customSignatures: next });
                        }
                      };
                      return (
                        <button
                          key={label}
                          type="button"
                          className={`badge border-0 filter-pill ${allSelected ? 'active' : ''}`}
                          style={allSelected ? { backgroundColor: bg, color: text } : undefined}
                          onClick={handleClick}
                          title={
                            allSelected
                              ? `Deselect all ${label} rules`
                              : `Select all ${label} rules`
                          }
                        >
                          {label}
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Suricata IDS alerts — searchable list (signatures are long and can be many) */}
              {suricataAlertOptions.length > 0 && (
                <div className="col-12">
                  <PillSectionHeader
                    label="IDS Alerts"
                    info={
                      <InfoPopover
                        id="info-idsalerts"
                        title="IDS Alerts"
                        body="Filter by Suricata IDS signature alerts (Emerging Threats Open ruleset). Only signatures that matched at least one conversation in this file are shown."
                      />
                    }
                    onSelectAll={() => onFiltersChange({ suricataAlerts: suricataAlertOptions })}
                    onDeselectAll={() => onFiltersChange({ suricataAlerts: [] })}
                  />
                  {suricataAlertOptions.length > 8 && (
                    <input
                      type="text"
                      className="form-control form-control-sm mb-2"
                      placeholder="Search IDS alerts…"
                      value={idsSearch}
                      onChange={e => setIdsSearch(e.target.value)}
                    />
                  )}
                  <div
                    className="d-flex flex-column gap-1"
                    style={{ maxHeight: '180px', overflowY: 'auto' }}
                  >
                    {suricataAlertOptions
                      .filter(a => a.toLowerCase().includes(idsSearch.toLowerCase()))
                      .map(alert => {
                        const isActive = filters.suricataAlerts.includes(alert);
                        return (
                          <label
                            key={alert}
                            className="d-flex align-items-start gap-2"
                            style={{ cursor: 'pointer', fontSize: '0.8rem' }}
                          >
                            <input
                              type="checkbox"
                              className="form-check-input mt-1 flex-shrink-0"
                              style={isActive ? { backgroundColor: IDS_BADGE.bg, borderColor: IDS_BADGE.bg } : undefined}
                              checked={isActive}
                              onChange={() =>
                                toggle('suricataAlerts', alert, filters.suricataAlerts)
                              }
                            />
                            <span>{alert}</span>
                            <FilterPillCount n={countOf('suricataAlerts', alert)} />
                          </label>
                        );
                      })}
                  </div>
                </div>
              )}

              {/* ATT&CK (#1480): conversations whose IDS alerts carry a tactic or technique. Ids in
                  the filter that aren't listed (a parent technique, a hand-written link) still
                  show, checked, so an active filter can always be seen and taken off. */}
              {(attackOptions.length > 0 || (filters.attack?.length ?? 0) > 0) && (
                <div className="col-12" data-testid="filter-attack">
                  <PillSectionHeader
                    label="MITRE ATT&CK"
                    info={<AttackFilterInfo />}
                    onSelectAll={() => onFiltersChange({ attack: attackOptions.filter(o => o.kind === 'TACTIC').map(o => o.id) })}
                    onDeselectAll={() => onFiltersChange({ attack: [] })}
                  />
                  <div className="d-flex flex-column gap-1">
                    {[
                      ...attackOptions,
                      ...(filters.attack ?? [])
                        .filter(id => !attackOptions.some(o => o.id === id))
                        .map(id => ({ id, name: null, kind: 'TECHNIQUE' as const, tacticId: '', alerts: -1, ruleMatches: 0 })),
                    ].map(o => {
                      const selected = filters.attack ?? [];
                      const isActive = selected.includes(o.id);
                      const unlisted = o.alerts < 0;
                      return (
                        <label
                          key={`${o.tacticId}|${o.id}`}
                          className="d-flex align-items-start gap-2"
                          style={{ cursor: 'pointer', fontSize: '0.8rem', paddingLeft: o.kind === 'TECHNIQUE' && !unlisted ? '1.2rem' : 0 }}
                        >
                          <input
                            type="checkbox"
                            className="form-check-input mt-1 flex-shrink-0"
                            checked={isActive}
                            onChange={() => toggle('attack', o.id, selected)}
                          />
                          <span>
                            <code className="me-1">{o.id}</code>
                            {unlisted ? <span className="text-muted">in the filter; not one this capture&apos;s alerts list</span> : o.name}
                          </span>
                          {!unlisted && o.alerts > 0 && <FilterPillCount n={o.alerts} />}
                          {!unlisted && (o.ruleMatches ?? 0) > 0 && (
                            <span className="small text-muted text-nowrap">
                              {o.ruleMatches!.toLocaleString()} by your rules
                            </span>
                          )}
                        </label>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Country filter */}
              {countryOptions.length > 0 && (
                <div className="col-12">
                  <PillSectionHeader
                    label="Country"
                    info={
                      <InfoPopover
                        id="info-country"
                        title="Country filter"
                        body="Filter by the country of external IP addresses (source or destination). Based on the bundled DB-IP Lite geolocation data, or ipinfo.io if the install has opted in to it."
                      />
                    }
                    onSelectAll={() =>
                      onFiltersChange({ countries: countryOptions.map(o => o.split('|')[0]) })
                    }
                    onDeselectAll={() => onFiltersChange({ countries: [] })}
                  />
                  <div className="d-flex flex-wrap gap-1 mt-1">
                    {countryOptions
                      .map(o => o.split('|'))
                      .filter(([code]) => code)
                      .map(([code, name]) => {
                        const selected = (filters.countries ?? []).includes(code);
                        return (
                          <button
                            key={code}
                            type="button"
                            className={`badge rounded-pill border-0 filter-pill ${selected ? 'active' : ''}`}
                            style={
                              selected ? { backgroundColor: '#0d6efd', color: '#fff' } : undefined
                            }
                            title={name}
                            onClick={() => toggle('countries', code, filters.countries ?? [])}
                          >
                            {countryFlag(code)} {code}
                            <FilterPillCount n={countOf('countries', code)} />
                          </button>
                        );
                      })}
                  </div>
                </div>
              )}

              {/* Device type filter */}
              {presentDeviceTypes && presentDeviceTypes.length > 0 && (
              <div className="col-12">
                <PillSectionHeader
                  label="Device Type"
                  info={
                    <InfoPopover
                      id="info-devicetype"
                      title="Device Type"
                      body="Device types are inferred using a multi-signal heuristic: MAC OUI vendor lookup, TTL fingerprinting, observed application profiles from nDPI, and traffic patterns (e.g. port usage, peer count). Custom signatures can override the classification with 100% confidence. Click a device type badge in conversation details to see the confidence score and evidence."
                    />
                  }
                  onSelectAll={() => onFiltersChange({ deviceTypes: presentDeviceTypes })}
                  onDeselectAll={() => onFiltersChange({ deviceTypes: [] })}
                />
                <div className="d-flex flex-wrap gap-1 mt-1">
                  {presentDeviceTypes.map(dt => {
                    const selected = (filters.deviceTypes ?? []).includes(dt);
                    const bg = deviceTypeColor(dt);
                    return (
                      <button
                        key={dt}
                        type="button"
                        className={`badge rounded-pill border-0 filter-pill ${selected ? 'active' : ''}`}
                        style={
                          selected ? { backgroundColor: bg, color: getTextColor(bg) } : undefined
                        }
                        onClick={() => toggle('deviceTypes', dt, filters.deviceTypes ?? [])}
                      >
                        {deviceTypeLabel(dt)}
                        <FilterPillCount n={countOf('deviceTypes', dt)} />
                      </button>
                    );
                  })}
                </div>
              </div>
              )}

            </div>

      </SideDrawer>
    </div>
  );
}
