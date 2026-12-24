import { formatDate } from '@/utils/formatters/time';
import { useEffect, useId, useMemo, useRef, useState, type ReactNode } from 'react';
import { Button } from '@/components/ui/button';
import { InfoPopover } from '@components/common/InfoPopover';
import { EscapableOverlayTrigger } from '@components/common/EscapableOverlayTrigger';
import type {
  AgentHypothesis,
  Finding,
  StoryAggregates,
  StoryTimelineEvent,
  TimelineDataPoint,
} from '@/types';
import { stepArgs, type ChatStep } from '@/features/chat/chatService';
import { formatBytes, formatDuration, formatNumber, formatSpan, plural } from '@/utils/formatters';
import { findingSeverityHex } from '@/utils/severityColors';
import { bySeverity } from './matchFindings';
import { eventClock } from './eventClock';
import { Input } from '@/components/ui/input';
import { InfoIcon } from 'lucide-react';

const FINDING_LABEL: Record<Finding['severity'], string> = {
  CRITICAL: 'Critical',
  HIGH: 'High',
  MEDIUM: 'Medium',
  LOW: 'Low',
};

function Dot({ severity }: { severity: string }) {
  return (
    <span
      className="briefing-sdot"
      style={{ background: findingSeverityHex(severity) }}
      aria-hidden="true"
    />
  );
}

/** One finding's identity across filters, so an opened row stays with its finding. */
const findingKey = (f: Finding) => `${f.type}|${f.title}|${f.affectedIps.join(',')}`;

/** "123.45.67.89 → 127.0.0.1": the hosts a finding names, two at most. */
const where = (f: Finding) =>
  f.affectedIps.length === 0
    ? ''
    : f.affectedIps.length <= 2
      ? f.affectedIps.join(' → ')
      : `${f.affectedIps[0]} +${f.affectedIps.length - 1}`;

/** An explainer behind an ⓘ, in the story's own style. */
function Explainer({
  id,
  label,
  title,
  source,
  anchor,
  children,
}: {
  id: string;
  label: string;
  title: string;
  source: string;
  anchor: string;
  children: ReactNode;
}) {
  const popover = (
    <InfoPopover
      id={id}
      kind="How it works"
      title={title}
      source={source}
      docs="features/story-mode"
      docsAnchor={anchor}
    >
      {children}
    </InfoPopover>
  );
  return (
    <EscapableOverlayTrigger trigger="click" placement="left" overlay={popover}>
      <Button variant="link" type="button" className="briefing-info p-0" aria-label={label}>
        <InfoIcon aria-hidden="true" />
      </Button>
    </EscapableOverlayTrigger>
  );
}

export function FindingsExplainer() {
  return (
    <Explainer
      id="info-findings"
      label="About the findings"
      title="How findings are made"
      source="8 detectors"
      anchor="deterministic-findings"
    >
      <p className="mb-2">
        Computed from every conversation, not by the LLM: <strong>nDPI risks</strong>,{' '}
        <strong>beacons</strong>, <strong>TLS anomalies</strong>, <strong>volume</strong>,{' '}
        <strong>fan-out</strong>, <strong>long sessions</strong>, <strong>unknown apps</strong> and{' '}
        <strong>port mismatches</strong>.
      </p>
      <p className="mb-0">
        The story is written from these and can&apos;t add findings of its own. Each one sits under
        the part of the story that talks about it; all of them are in Every finding.
      </p>
    </Explainer>
  );
}

/** One finding as a row: severity, what, where; opens to its summary and numbers. */
function FindingRow({ finding, note }: { finding: Finding; note?: string }) {
  const [open, setOpen] = useState(false);
  const id = useId();
  const metrics = Object.entries(finding.metrics ?? {}).filter(([, v]) => v !== null && v !== '');
  return (
    <li className="briefing-row-item">
      <button
        type="button"
        className="briefing-row"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen(o => !o)}
      >
        <Dot severity={finding.severity} />
        <span className="briefing-row-what">
          <span className="sr-only">{FINDING_LABEL[finding.severity]}: </span>
          {finding.title}
          {note && <span className="briefing-row-note"> · {note}</span>}
        </span>
        <span className="briefing-row-where">{where(finding)}</span>
      </button>
      {open && (
        <div
          id={id}
          className="briefing-row-detail -mt-0.5 mr-0 mb-2 ml-5 text-[0.8rem] leading-[1.5] text-(--tp-text-muted)"
        >
          <p className="mb-1">{finding.summary}</p>
          {metrics.length > 0 && (
            <div className="briefing-row-metrics">
              {metrics.map(([k, v]) => (
                <span key={k}>
                  {k} <b>{String(v)}</b>
                </span>
              ))}
            </div>
          )}
          {finding.affectedIps.length > 2 && (
            <div className="briefing-mono">{finding.affectedIps.join(', ')}</div>
          )}
        </div>
      )}
    </li>
  );
}

/** A part's findings under its text, most severe first, the first few shown. */
export function PartFindings({ findings, shown = 3 }: { findings: Finding[]; shown?: number }) {
  const [all, setAll] = useState(false);
  const sorted = useMemo(() => [...findings].sort(bySeverity), [findings]);
  const visible = all ? sorted : sorted.slice(0, shown);
  return (
    <div className="briefing-ev">
      <div className="briefing-ev-head">
        <b>Evidence</b> · {plural(findings.length, 'finding')} from the detectors
      </div>
      <ul className="briefing-rows">
        {visible.map(f => (
          <FindingRow key={findingKey(f)} finding={f} />
        ))}
      </ul>
      {sorted.length > shown && (
        <button
          type="button"
          className="briefing-more"
          aria-expanded={all}
          onClick={() => setAll(a => !a)}
        >
          {all ? 'Show fewer' : `Show ${sorted.length - shown} more`}
        </button>
      )}
    </div>
  );
}

const PAGE = 10;
const SEVERITIES: Finding['severity'][] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

/** Every finding, searchable: the ones the story shows say where. */
export function EveryFinding({
  findings,
  partOf,
}: {
  findings: Finding[];
  partOf: Map<Finding, string>;
}) {
  const [query, setQuery] = useState('');
  const [severity, setSeverity] = useState<Finding['severity'] | null>(null);
  const [onlyLoose, setOnlyLoose] = useState(false);
  const [limit, setLimit] = useState(PAGE);
  const counts = useMemo(
    () =>
      Object.fromEntries(SEVERITIES.map(s => [s, findings.filter(f => f.severity === s).length])),
    [findings]
  );
  const q = query.trim().toLowerCase();
  const matches = useMemo(
    () =>
      [...findings]
        .sort(bySeverity)
        .filter(f => !severity || f.severity === severity)
        .filter(f => !onlyLoose || !partOf.has(f))
        .filter(
          f =>
            !q ||
            f.title.toLowerCase().includes(q) ||
            f.summary.toLowerCase().includes(q) ||
            f.type.toLowerCase().includes(q) ||
            f.affectedIps.some(ip => ip.includes(q))
        ),
    [findings, severity, onlyLoose, partOf, q]
  );
  const reset = () => setLimit(PAGE);
  const loose = findings.filter(f => !partOf.has(f)).length;
  return (
    <div>
      <div className="briefing-filters">
        <Input
          type="search"
          className="h-8 text-sm briefing-search"
          placeholder="Search a host, a type, a word…"
          aria-label="Search the findings"
          value={query}
          onChange={e => {
            setQuery(e.target.value);
            reset();
          }}
        />
        <div className="briefing-chips flex flex-wrap gap-1.5" role="group" aria-label="Severity">
          <button
            type="button"
            className={`briefing-chip${severity === null ? ' on' : ''}`}
            aria-pressed={severity === null}
            onClick={() => {
              setSeverity(null);
              reset();
            }}
          >
            All {findings.length}
          </button>
          {SEVERITIES.filter(s => counts[s] > 0).map(s => (
            <button
              key={s}
              type="button"
              className={`briefing-chip${severity === s ? ' on' : ''}`}
              aria-pressed={severity === s}
              onClick={() => {
                setSeverity(s);
                reset();
              }}
            >
              <Dot severity={s} />
              {FINDING_LABEL[s]} {counts[s]}
            </button>
          ))}
        </div>
        {loose > 0 && loose < findings.length && (
          <button
            type="button"
            className={`briefing-chip${onlyLoose ? ' on' : ''}`}
            aria-pressed={onlyLoose}
            onClick={() => {
              setOnlyLoose(v => !v);
              reset();
            }}
          >
            Not in the story ({loose})
          </button>
        )}
      </div>
      {matches.length === 0 ? (
        <p className="briefing-quiet my-1.5 mx-0 text-[0.82rem] text-(--tp-text-muted)">
          No findings match.
        </p>
      ) : (
        <ul className="briefing-rows">
          {matches.slice(0, limit).map(f => (
            <FindingRow
              key={findingKey(f)}
              finding={f}
              note={partOf.has(f) ? `in “${partOf.get(f)}”` : undefined}
            />
          ))}
        </ul>
      )}
      {matches.length > limit && (
        <button type="button" className="briefing-more" onClick={() => setLimit(l => l + PAGE * 3)}>
          {matches.length - limit <= PAGE * 3
            ? `Show ${matches.length - limit} more`
            : `Show ${PAGE * 3} more of ${matches.length - limit}`}
        </button>
      )}
    </div>
  );
}

/** Pins closer than this many pixels are nudged apart so their numbers stay readable. */
const PIN_GAP_PX = 20;

/** Where each timed event's pin sits on the strip, numbered as the list numbers them. */
function pins(
  events: StoryTimelineEvent[],
  start: number,
  end: number,
  step: number,
  widthPx: number
) {
  const gap = (PIN_GAP_PX / widthPx) * 100;
  const edge = gap / 2;
  // Nudged apart in time order, whatever order the list is in; each keeps its list number.
  const timed = events
    .map((e, i) => ({ n: i + 1, type: e.type, at: e.timestamp }))
    // A time written to the minute can fall just before the first bucket: within one bucket counts.
    .filter(
      (p): p is { n: number; type: StoryTimelineEvent['type']; at: number } =>
        p.at != null && p.at >= start - step && p.at <= end + step
    )
    .sort((a, b) => a.at - b.at)
    .map(p => ({
      n: p.n,
      type: p.type,
      left: Math.min(100, Math.max(0, ((p.at - start) / (end - start)) * 100)),
    }));
  for (let i = 0; i < timed.length; i++)
    timed[i].left = Math.max(timed[i].left, i === 0 ? edge : timed[i - 1].left + gap);
  // Pins pushed past the right edge come back from it, keeping their order.
  for (let i = timed.length - 1; i >= 0; i--) {
    const limit = i === timed.length - 1 ? 100 - edge : timed[i + 1].left - gap;
    timed[i].left = Math.max(edge, Math.min(timed[i].left, limit));
  }
  return timed;
}

/**
 * Packets over the capture as a strip, with the story's timed events numbered on it: what happened
 * read against when the traffic was. The full chart (protocols, granularity) opens below.
 */
export function TrafficStrip({
  data,
  events,
  chart,
}: {
  data: TimelineDataPoint[];
  events: StoryTimelineEvent[];
  chart?: ReactNode;
}) {
  const [full, setFull] = useState(false);
  // The strip's width, so pins are kept a readable number of pixels apart at any size.
  const stripRef = useRef<HTMLDivElement>(null);
  const [widthPx, setWidthPx] = useState(660);
  useEffect(() => {
    const el = stripRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver(([entry]) => {
      if (entry.contentRect.width > 0) setWidthPx(entry.contentRect.width);
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);
  const start = data[0].timestamp;
  // The bucket size from the first two points; a degenerate series (one time) still gets a width.
  const step = Math.max(1000, data.length > 1 ? data[1].timestamp - data[0].timestamp : 60_000);
  const end = Math.max(data[data.length - 1].timestamp + step, start + step);
  const peak = Math.max(1, ...data.map(d => d.packetCount));
  const multiDay = formatDate(start) !== formatDate(end);
  return (
    <div className="briefing-strip-wrap">
      <div
        ref={stripRef}
        className="briefing-strip relative flex items-end gap-[1px] h-18 pt-3.5 border-b border-b-(--tp-border)"
        role="img"
        aria-label={`Packets over time, ${eventClock(start, true)} to ${eventClock(end, true)}, at most ${formatNumber(peak)} per ${formatSpan(step)}`}
      >
        {data.map((d, i) => (
          <span
            key={i}
            className={`briefing-bar${d.packetCount > peak * 0.4 ? ' high' : ''}`}
            style={{
              height: `${Math.max(d.packetCount > 0 ? 4 : 1, (d.packetCount / peak) * 100)}%`,
            }}
          />
        ))}
        {pins(events, start, end, step, widthPx).map(({ n, type, left }) => (
          <span
            key={n}
            className={`briefing-pin briefing-pin-${type}`}
            style={{ left: `${left}%` }}
            aria-hidden="true"
          >
            {n}
          </span>
        ))}
      </div>
      <div className="briefing-strip-axis">
        <span>{eventClock(start, multiDay)}</span>
        <span>packets per {formatSpan(step)}</span>
        <span>{eventClock(end, multiDay)}</span>
      </div>
      {chart && (
        <>
          <button
            type="button"
            className="briefing-more"
            aria-expanded={full}
            onClick={() => setFull(f => !f)}
          >
            {full ? 'Hide the full chart' : 'Show the full chart, by protocol'}
          </button>
          {full && <div className="briefing-chart mt-2.5">{chart}</div>}
        </>
      )}
    </div>
  );
}

const ASNS_SHOWN = 4;
const PROTOCOLS_SHOWN = 5;

/** The capture's traffic as a whole (the aggregates), computed from every conversation. */
export function TrafficMakeup({ aggregates }: { aggregates: StoryAggregates }) {
  const [allAsns, setAllAsns] = useState(false);
  const [allProtocols, setAllProtocols] = useState(false);
  const cov = aggregates.coverage;
  const atRisk = aggregates.protocolRiskMatrix.reduce((s, r) => s + r.atRisk, 0);
  const protocols = [...aggregates.protocolRiskMatrix].sort(
    (a, b) => b.atRisk - a.atRisk || b.total - a.total
  );
  const asns = aggregates.topExternalAsns;
  const tls = aggregates.tlsAnomalySummary;
  const tlsBad = tls.selfSigned + tls.expired + tls.unknownCa;
  const maxAsn = Math.max(1, ...asns.map(a => a.pct));
  return (
    <div className="briefing-makeup">
      <div className="briefing-makeup-col">
        <span className="briefing-eyebrow">Outside networks</span>
        {asns.length === 0 ? (
          <p className="briefing-quiet my-1.5 mx-0 text-[0.82rem] text-(--tp-text-muted)">
            No traffic left the network.
          </p>
        ) : (
          <ul className="briefing-rows">
            {(allAsns ? asns : asns.slice(0, ASNS_SHOWN)).map((a, i) => (
              <li key={i} className="briefing-row briefing-row-static briefing-row-bar">
                <span className="briefing-row-what">
                  {a.org || 'Unknown'}
                  <span className="briefing-row-note">
                    {' '}
                    · {[a.asn, a.country].filter(Boolean).join(' · ')}
                    {a.asn || a.country ? ' · ' : ''}
                    {plural(a.flowCount, 'flow')}, {formatBytes(a.bytes)}
                  </span>
                </span>
                <span className="briefing-meter" aria-hidden="true">
                  <span style={{ width: `${(a.pct / maxAsn) * 100}%` }} />
                </span>
                <span className="briefing-row-where">{a.pct.toFixed(1)}%</span>
              </li>
            ))}
          </ul>
        )}
        {asns.length > ASNS_SHOWN && (
          <button
            type="button"
            className="briefing-more"
            aria-expanded={allAsns}
            onClick={() => setAllAsns(v => !v)}
          >
            {allAsns ? 'Show fewer' : `All ${asns.length} networks`}
          </button>
        )}
      </div>
      <div className="briefing-makeup-col">
        <span className="briefing-eyebrow">Protocols, by flows with an nDPI risk</span>
        <ul className="briefing-rows">
          {(allProtocols ? protocols : protocols.slice(0, PROTOCOLS_SHOWN)).map((p, i) => (
            <li key={i} className="briefing-row briefing-row-static briefing-row-bar">
              <span className="briefing-row-what">{p.protocol}</span>
              <span className={`briefing-meter${p.atRisk > 0 ? ' risk' : ''}`} aria-hidden="true">
                <span style={{ width: `${p.total > 0 ? (p.atRisk / p.total) * 100 : 0}%` }} />
              </span>
              <span className="briefing-row-where">
                {formatNumber(p.atRisk)} of {formatNumber(p.total)}
              </span>
            </li>
          ))}
        </ul>
        {protocols.length > PROTOCOLS_SHOWN && (
          <button
            type="button"
            className="briefing-more"
            aria-expanded={allProtocols}
            onClick={() => setAllProtocols(v => !v)}
          >
            {allProtocols ? 'Show fewer' : `All ${protocols.length} protocols`}
          </button>
        )}
      </div>
      {aggregates.beaconCandidates.length > 0 && (
        <div className="briefing-makeup-col briefing-makeup-wide">
          <span className="briefing-eyebrow">Beacon-like timing</span>
          <ul className="briefing-rows">
            {aggregates.beaconCandidates.map((b, i) => (
              <li key={i} className="briefing-row briefing-row-static">
                <Dot severity="HIGH" />
                <span className="briefing-row-what">
                  <span className="briefing-mono">
                    {b.srcIp} → {b.dstIp ?? '?'}:{b.dstPort ?? '*'}
                  </span>
                  <span className="briefing-row-note">
                    {' '}
                    · {b.appName ?? b.protocol} · {plural(b.flowCount, 'flow')} every{' '}
                    {formatDuration(b.avgIntervalMs)}
                  </span>
                </span>
                <span className="briefing-row-where">jitter {(b.cv * 100).toFixed(1)}%</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      <MakeupFacts
        facts={[
          [
            `${formatNumber(cov.totalConversations)} flows`,
            `${formatNumber(cov.totalPackets)} packets`,
          ],
          [
            `${cov.totalConversations > 0 ? ((atRisk / cov.totalConversations) * 100).toFixed(1) : '0.0'}% at risk`,
            'flows with an nDPI risk',
          ],
          [`${aggregates.unknownAppPct.toFixed(1)}% unknown`, 'no application identified'],
          tls.total === 0
            ? ['No TLS', 'no certificates to check']
            : [
                `${tlsBad} TLS ${tlsBad === 1 ? 'anomaly' : 'anomalies'}`,
                tlsBad === 0
                  ? `all ${tls.total} TLS flows OK`
                  : [
                      tls.selfSigned && `${tls.selfSigned} self-signed`,
                      tls.expired && `${tls.expired} expired`,
                      tls.unknownCa && `${tls.unknownCa} unknown issuer`,
                    ]
                      .filter(Boolean)
                      .join(', '),
              ],
          [
            plural(aggregates.beaconCandidates.length, 'beacon candidate'),
            'regular, automated timing',
          ],
        ]}
      />
    </div>
  );
}

function MakeupFacts({ facts }: { facts: [string, string][] }) {
  return (
    <div className="briefing-makeup-facts">
      {facts.map(([b, t]) => (
        <div key={b} className="briefing-mnote">
          <b>{b}</b>
          {t}
        </div>
      ))}
    </div>
  );
}

export function MakeupExplainer() {
  return (
    <Explainer
      id="info-aggregates"
      label="About the traffic make-up"
      title="Traffic make-up"
      source="every conversation"
      anchor="traffic-make-up"
    >
      <p className="mb-2">
        Computed from <strong>every conversation</strong> in the capture, not just the sample the
        LLM read, so it reflects the whole capture.
      </p>
      <p className="mb-2">
        <strong>Beacon-like timing</strong>: three or more connections to the same destination,
        tested for regularity by the spread of the gaps between them (jitter under 10% is highly
        regular). Short captures can give false positives, and NTP or telemetry can look like this.
      </p>
      <p className="mb-0">
        <strong>TLS</strong> reads the certificate issuers seen during analysis; they aren&apos;t
        re-checked. Network and country come from the bundled GeoIP database.
      </p>
    </Explainer>
  );
}

const HYPOTHESIS: Record<AgentHypothesis['status'], string> = {
  SUPPORTED: 'Supported',
  REFUTED: 'Ruled out',
  OPEN: 'Open',
};

const STOPPED: Record<string, string> = {
  rounds: 'It stopped at its limit on rounds of lookups.',
  calls: 'It stopped at its limit on lookups.',
  time: 'It ran out of time, so some explanations may be unexamined.',
  error: 'An error cut it short; what it found before that is kept.',
  context: "Its lookups filled the model's context, so it stopped there.",
};

/** The explanations the investigation tested, each opening to its evidence, then every lookup it made. */
export function Tested({
  hypotheses,
  steps,
  stopped,
}: {
  hypotheses: AgentHypothesis[];
  steps: ChatStep[];
  stopped?: string | null;
}) {
  const [openRow, setOpenRow] = useState<number | null>(null);
  const [showSteps, setShowSteps] = useState(false);
  const base = useId();
  return (
    <>
      {stopped && STOPPED[stopped] && (
        <p className="briefing-stopped mt-2.5 mx-0 mb-0 py-2 px-3 rounded-[8px] bg-(--tp-bg-subtle) text-[0.8rem] text-(--tp-text)">
          {STOPPED[stopped]}
        </p>
      )}
      {hypotheses.length > 0 && (
        <ul className="briefing-hyps">
          {hypotheses.map((h, i) => {
            const open = openRow === i;
            return (
              <li key={i} className="briefing-hyp-item">
                <button
                  type="button"
                  className="briefing-hyp"
                  aria-expanded={h.evidence ? open : undefined}
                  aria-controls={h.evidence ? `${base}-${i}` : undefined}
                  onClick={() => h.evidence && setOpenRow(open ? null : i)}
                >
                  <span className={`briefing-tag briefing-hyp-${h.status.toLowerCase()}`}>
                    {HYPOTHESIS[h.status]}
                  </span>
                  <span className="briefing-hyp-text">{h.hypothesis}</span>
                  <span className="briefing-hyp-conf">{h.confidence.toLowerCase()} confidence</span>
                </button>
                {h.evidence && (
                  <div
                    id={`${base}-${i}`}
                    className={`briefing-hyp-evidence${open ? ' open' : ''}`}
                  >
                    {h.evidence}
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {steps.length > 0 && (
        <div className="briefing-ev">
          <button
            type="button"
            className="briefing-more"
            aria-expanded={showSteps}
            aria-controls={`${base}-steps`}
            onClick={() => setShowSteps(v => !v)}
          >
            {showSteps ? 'Hide the lookups' : `See each of the ${plural(steps.length, 'lookup')}`}
          </button>
          {showSteps && (
            <ol
              id={`${base}-steps`}
              className="briefing-steps list-none mt-2 mx-0 mb-0 pt-0 pr-0 pb-0 pl-3 [border-left:2px_solid_var(--tp-primary-subtle,_#ede9fe)]"
            >
              {steps.map((s, i) => (
                <li
                  key={i}
                  className="briefing-step grid [grid-template-columns:22px_minmax(0,_1fr)] gap-2 py-[5px] px-0 text-[0.82rem] leading-[1.5] text-(--tp-text)"
                >
                  <span className="briefing-step-n">{i + 1}</span>
                  <span>
                    <b>{s.label}</b> <span className="briefing-mono">{stepArgs(s)}</span>
                    {s.status === 'FAILED' && (
                      <span className="briefing-tag briefing-tag-critical ml-1">failed</span>
                    )}
                    {s.summary && (
                      <span className="briefing-step-summary block text-(--tp-text-muted)">
                        {s.summary}
                      </span>
                    )}
                  </span>
                </li>
              ))}
            </ol>
          )}
        </div>
      )}
    </>
  );
}
