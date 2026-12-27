import {
  BROWSER_ZONE,
  displayTimeZonePreference,
  formatDate,
  zoneLabel,
} from '@/utils/formatters/time';
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import type {
  AgentHypothesis,
  CategoryStatus,
  Finding,
  NarrativeSection,
  Story,
  StoryTimelineEvent,
  TimelineDataPoint,
} from '@/types';
import { plural } from '@/utils/formatters';
import { statusCounts } from '@/features/insights/categoryStatus';
import { InvestigationPanel } from '@components/story/InvestigationPanel';
import { renderNarrative } from './renderNarrative';
import { eventClock } from './eventClock';
import { matchFindings } from './matchFindings';
import {
  EveryFinding,
  FindingsExplainer,
  MakeupExplainer,
  PartFindings,
  Tested,
  TrafficMakeup,
  TrafficStrip,
} from './BriefingEvidence';
import { PartAttack, StoryAttackLine } from './PartAttack';
import './StoryBriefing.css';

type Severity = 'critical' | 'suspicious' | 'normal';

interface StoryBriefingProps {
  story: Story;
  /** The investigation's categories: the counts under the headline and in the outline. */
  categories: CategoryStatus[] | null;
  /** The row above the headline: when it was written, the rules it used, Regenerate. */
  head: ReactNode;
  /** Where the checks stand (StorySummary, bare): what's answered, open, ruled out, unseen; omitted when there's nothing to say. */
  checks?: ReactNode;
  /** Packets over the capture, for the strip under "What happened"; empty while loading. */
  traffic?: TimelineDataPoint[];
  /** The full traffic chart (protocols, granularity), opened from under the strip. */
  trafficChart?: ReactNode;
  /** Opens the chat with this text ready to send; without it (no chat here), no "Ask" buttons. */
  onAsk?: (prompt: string) => void;
}

interface Part {
  id: string;
  title: string;
  severity?: Severity | null;
  node: ReactNode;
}

const SEVERITY_LABEL: Record<Severity, string> = {
  critical: 'Critical',
  suspicious: 'Suspicious',
  normal: '',
};

const NO_HYPOTHESES: AgentHypothesis[] = [];
const NO_FINDINGS: Finding[] = [];
const NO_TRAFFIC: TimelineDataPoint[] = [];

/** The narrative's retelling of the ruled-out explanations, which the prompt titles this way. */
const ALTERNATIVES = /^alternatives?( explanations?)? (considered|ruled out)/i;

/** A part's severity: the model's, else an anomaly section reads as suspicious. */
const partSeverity = (s: NarrativeSection): Severity | null =>
  s.severity ?? (s.type === 'anomaly' ? 'suspicious' : null);

const RANK: Record<Severity, number> = { normal: 0, suspicious: 1, critical: 2 };

/** The day an event falls on, on the display clock. */
const localDay = (ms: number) => formatDate(ms);

const sectionId = (title: string, i: number) =>
  `story-${
    title
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '') || 'part'
  }-${i}`;

function worst(levels: (Severity | null | undefined)[]): Severity | null {
  let w: Severity | null = null;
  for (const l of levels) if (l && (!w || RANK[l] > RANK[w])) w = l;
  return w;
}

/** Events in time order when every one has a time; otherwise in the order the story gave them. */
const ordered = (events: StoryTimelineEvent[]) =>
  events.every(e => e.timestamp != null)
    ? [...events].sort((a, b) => (a.timestamp ?? 0) - (b.timestamp ?? 0))
    : events;

/** The numbers a section rests on and the hosts it names, beside its text. */
function Margin({ section, onAsk }: { section: NarrativeSection; onAsk?: () => void }) {
  const facts = section.keyFacts ?? [];
  const hosts = (section.relatedData?.hosts ?? []).slice(0, 4);
  return (
    <aside className="briefing-margin" aria-label={`${section.title}: key facts`}>
      {facts.map((f, i) => (
        <div key={i} className="briefing-mnote">
          <b>{f}</b>
        </div>
      ))}
      {hosts.length > 0 && (
        <div className="briefing-mnote">
          <span className="briefing-eyebrow">{hosts.length === 1 ? 'Host' : 'Hosts'}</span>
          {hosts.map((h, i) => (
            <span key={i} className="briefing-mono">
              {h}
            </span>
          ))}
        </div>
      )}
      {onAsk && (
        <button type="button" className="briefing-ask" onClick={onAsk}>
          Ask about this section <span aria-hidden="true">→</span>
        </button>
      )}
    </aside>
  );
}

/** The story's events, numbered to match the pins on the traffic strip when it is shown. */
function Events({ events, numbered }: { events: StoryTimelineEvent[]; numbered: boolean }) {
  const days = new Set(
    events.filter(e => e.timestamp != null).map(e => localDay(e.timestamp as number))
  );
  const withDate = days.size > 1;
  return (
    <ol className="briefing-events">
      {events.map((e, i) => (
        <li
          key={i}
          className={`briefing-event grid [grid-template-columns:116px_minmax(0,_1fr)] gap-3.5 pt-2.5 pr-0 pb-2.5 pl-3 [border-left:3px_solid_var(--tp-border,_#e3e6ec)] text-[0.88rem] leading-[1.55] briefing-event-${e.type}`}
        >
          {e.timestamp != null ? (
            <time className="briefing-event-time" dateTime={new Date(e.timestamp).toISOString()}>
              {numbered && (
                <span className={`briefing-event-n briefing-pin-${e.type}`}>{i + 1}</span>
              )}
              {eventClock(e.timestamp, withDate)}
            </time>
          ) : (
            <span className="briefing-event-time" aria-hidden="true" />
          )}
          <div className="briefing-event-body">
            <div className="briefing-event-title">
              {e.title}
              {SEVERITY_LABEL[e.type] && (
                <span className={`briefing-tag briefing-tag-${e.type}`}>
                  {SEVERITY_LABEL[e.type]}
                </span>
              )}
            </div>
            {e.description && (
              <div className="briefing-event-text">{renderNarrative(e.description)}</div>
            )}
          </div>
        </li>
      ))}
    </ol>
  );
}

const COVERAGE_PARTS = [
  { key: 'answered', status: 'ANSWERED' },
  { key: 'out', status: 'RULED_OUT' },
  { key: 'open', status: 'OPEN' },
  { key: 'none', status: 'NOT_OBSERVABLE' },
] as const;

/** Where the checks stand as one bar: answered, ruled out, open, not observable. */
function CoverageBar({ counts }: { counts: Record<CategoryStatus['status'], number> }) {
  return (
    <div
      className="briefing-coverage-bar"
      role="img"
      aria-label={`${counts.ANSWERED} answered, ${counts.RULED_OUT} ruled out, ${counts.OPEN} open, ${counts.NOT_OBSERVABLE} not observable`}
    >
      {COVERAGE_PARTS.map(p =>
        counts[p.status] > 0 ? (
          <span
            key={p.key}
            className={`briefing-cov-${p.key}`}
            style={{ flexGrow: counts[p.status] }}
          />
        ) : null
      )}
    </div>
  );
}

/**
 * The story as one document you read down (canvas Story I): an outline with each part's severity on
 * the left; the verdict as the headline with where the checks stand under it; each part opens with
 * its point in one sentence, its numbers in the margin, and the findings it rests on under its text.
 * The traffic strip carries the events; the investigation's verdicts open to their lookups; the
 * open checks and every finding close it. Stories written before headlines and ledes still read.
 */
export function StoryBriefing({
  story,
  categories,
  head,
  checks,
  traffic = NO_TRAFFIC,
  trafficChart,
  onAsk,
}: StoryBriefingProps) {
  const hypotheses = story.agentHypotheses ?? NO_HYPOTHESES;
  const findings = story.findings ?? NO_FINDINGS;
  const coverage = useMemo(
    () => (categories?.length ? statusCounts(categories) : null),
    [categories]
  );

  const parts = useMemo<Part[]>(() => {
    const sections = story.narrative ?? [];
    const summaryIndex = sections.findIndex(s => s.type === 'summary');
    const summary = summaryIndex >= 0 ? sections[summaryIndex] : null;
    // The investigation's own verdicts replace the narrative's retelling of them.
    const rest = sections.filter(
      (s, i) => i !== summaryIndex && !(hypotheses.length > 0 && ALTERNATIVES.test(s.title.trim()))
    );
    const events = ordered(story.timeline ?? []);
    const byPart = matchFindings(rest, findings);
    const partOf = new Map<Finding, string>();
    byPart.forEach((fs, s) => fs.forEach(f => partOf.set(f, s.title)));
    const verdictSeverity = worst([...sections.map(partSeverity), ...events.map(e => e.type)]);
    const ask = (title: string) => (onAsk ? () => onAsk(`About "${title}": `) : undefined);
    const go = (id: string) => () =>
      document.getElementById(id)?.scrollIntoView({ block: 'start' });

    const out: Part[] = [];
    out.push({
      id: 'story-verdict',
      title: 'Verdict',
      severity: verdictSeverity,
      node: (
        <div className="briefing-sec briefing-verdict">
          <div className="briefing-text">
            {verdictSeverity && verdictSeverity !== 'normal' && (
              <span className={`briefing-tag briefing-tag-${verdictSeverity}`}>
                {SEVERITY_LABEL[verdictSeverity]}
              </span>
            )}
            <h1 className="briefing-headline mt-3 mx-0 mb-0 text-[1.85rem] leading-[1.25] font-semibold tracking-[-0.015em] text-(--tp-text) [text-wrap:balance]">
              {story.headline ?? summary?.lede ?? 'What this capture shows'}
            </h1>
            {story.headline && summary?.lede && <p className="briefing-lede">{summary.lede}</p>}
            {coverage && coverage.total > 0 && (
              <div className="briefing-stand">
                <span className="briefing-stand-label font-semibold">
                  {plural(coverage.total, 'check')}
                </span>
                <CoverageBar counts={coverage.counts} />
                <span className="briefing-stand-text">
                  <b>{coverage.counts.ANSWERED}</b> answered · <b>{coverage.counts.OPEN}</b> open ·{' '}
                  <b>{coverage.counts.RULED_OUT}</b> ruled out ·{' '}
                  <b>{coverage.counts.NOT_OBSERVABLE}</b> can&apos;t be seen
                </span>
                {checks && (
                  <button type="button" className="briefing-link" onClick={go('story-checked')}>
                    What&apos;s open
                  </button>
                )}
              </div>
            )}
            <StoryAttackLine fileId={story.fileId} categories={categories} />
            {summary && (
              <PartAttack ids={summary.attack} fileId={story.fileId} categories={categories} />
            )}
            {summary && <div className="briefing-body">{renderNarrative(summary.content)}</div>}
          </div>
          {summary && <Margin section={summary} onAsk={ask('the summary')} />}
        </div>
      ),
    });

    const showStrip = traffic.length > 1;
    if (events.length > 0 || showStrip) {
      out.push({
        id: 'story-what-happened',
        title: 'What happened',
        severity: worst(events.map(e => e.type)),
        node: (
          <div className="briefing-sec">
            <div className="briefing-text">
              <h2 className="briefing-h">What happened</h2>
              {showStrip && <TrafficStrip data={traffic} events={events} chart={trafficChart} />}
              {events.length > 0 && <Events events={events} numbered={showStrip} />}
            </div>
            <aside className="briefing-margin">
              <div className="briefing-mnote">
                <span className="briefing-eyebrow">Times</span>
                {displayTimeZonePreference() === BROWSER_ZONE ? 'Your local time' : 'Shown in'} (
                {zoneLabel()}). Change it in Settings.
              </div>
            </aside>
          </div>
        ),
      });
    }

    rest.forEach((s, i) => {
      const own = byPart.get(s);
      out.push({
        id: sectionId(s.title, i),
        title: s.title,
        severity: partSeverity(s),
        node: (
          <div className={`briefing-sec briefing-sec-${s.type}`}>
            <div className="briefing-text">
              <h2 className="briefing-h">{s.title}</h2>
              {s.lede && <p className="briefing-lede">{s.lede}</p>}
              <PartAttack ids={s.attack} fileId={story.fileId} categories={categories} />
              <div className="briefing-body">{renderNarrative(s.content)}</div>
              {own && own.length > 0 && <PartFindings findings={own} />}
            </div>
            <Margin section={s} onAsk={ask(s.title)} />
          </div>
        ),
      });
    });

    if (story.aggregates) {
      out.push({
        id: 'story-make-up',
        title: 'Traffic make-up',
        node: (
          <div className="briefing-sec briefing-sec-wide">
            <h2 className="briefing-h">
              Traffic make-up <MakeupExplainer />
            </h2>
            <p className="briefing-lede briefing-lede-quiet">
              Computed from every conversation, not by the LLM.
            </p>
            <TrafficMakeup aggregates={story.aggregates} />
          </div>
        ),
      });
    }

    const steps = story.agentSteps ?? [];
    const legacy = story.investigationSteps ?? [];
    if (hypotheses.length > 0 || steps.length > 0 || legacy.length > 0) {
      const held = hypotheses.filter(h => h.status === 'SUPPORTED').length;
      const out_ = hypotheses.filter(h => h.status === 'REFUTED').length;
      out.push({
        id: 'story-tested',
        title: 'What was tested',
        node: (
          <div className="briefing-sec">
            <div className="briefing-text">
              <h2 className="briefing-h">What was tested</h2>
              {hypotheses.length > 0 && (
                <p className="briefing-lede">
                  The investigation checked {plural(hypotheses.length, 'explanation')} against the
                  capture: {held} held, {out_} {out_ === 1 ? 'was' : 'were'} ruled out
                  {hypotheses.length - held - out_ > 0
                    ? `, ${hypotheses.length - held - out_} still open`
                    : ''}
                  .
                </p>
              )}
              {hypotheses.length > 0 || steps.length > 0 ? (
                <Tested hypotheses={hypotheses} steps={steps} stopped={story.agentStopped} />
              ) : (
                <div className="briefing-legacy mt-3">
                  <InvestigationPanel steps={legacy} />
                </div>
              )}
            </div>
            <aside className="briefing-margin">
              {steps.length > 0 && (
                <div className="briefing-mnote">
                  <b>{plural(steps.length, 'lookup')}</b>
                  {story.agentStopped && story.agentStopped !== 'answered'
                    ? 'stopped at a limit'
                    : 'until it was settled'}
                </div>
              )}
              {onAsk && (
                <button type="button" className="briefing-ask" onClick={ask('what was tested')}>
                  Ask about this section <span aria-hidden="true">→</span>
                </button>
              )}
            </aside>
          </div>
        ),
      });
    }

    if (checks)
      out.push({
        id: 'story-checked',
        title: "What's open",
        node: (
          <div className="briefing-sec">
            <div className="briefing-text">
              <h2 className="briefing-h">What&apos;s open</h2>
              {coverage && coverage.total > 0 && (
                <p className="briefing-lede">
                  {coverage.counts.OPEN > 0
                    ? `${coverage.counts.OPEN} of ${plural(coverage.total, 'check')} have no answer yet.`
                    : `All ${plural(coverage.total, 'check')} are settled.`}
                </p>
              )}
              <div className="briefing-checks mt-3.5">{checks}</div>
            </div>
            <aside className="briefing-margin">
              {coverage && coverage.total > 0 && (
                <div className="briefing-mnote">
                  <b>{coverage.counts.ANSWERED} answered</b>
                  {coverage.counts.RULED_OUT} ruled out, {coverage.counts.NOT_OBSERVABLE} can&apos;t
                  be seen in this capture
                </div>
              )}
            </aside>
          </div>
        ),
      });

    if (findings.length > 0) {
      const placed = partOf.size;
      out.push({
        id: 'story-findings',
        title: 'Every finding',
        node: (
          <div className="briefing-sec briefing-sec-wide">
            <h2 className="briefing-h">
              Every finding <FindingsExplainer />
            </h2>
            <p className="briefing-lede briefing-lede-quiet">
              {plural(findings.length, 'finding')} from the detectors
              {placed > 0
                ? `; ${placed} ${placed === 1 ? 'is' : 'are'} shown under the part of the story that talks about ${placed === 1 ? 'it' : 'them'}`
                : ''}
              .
            </p>
            <EveryFinding findings={findings} partOf={partOf} />
          </div>
        ),
      });
    }
    return out;
  }, [story, hypotheses, findings, coverage, checks, traffic, trafficChart, onAsk, categories]);

  // The outline marks the part being read: the first one under the header.
  const [active, setActive] = useState(parts[0]?.id);
  const refs = useRef<Record<string, HTMLElement | null>>({});
  const ids = parts.map(p => p.id).join('|');
  useEffect(() => {
    if (typeof IntersectionObserver === 'undefined') return;
    const order = ids.split('|');
    const seen = new Map<string, boolean>();
    const io = new IntersectionObserver(
      entries => {
        entries.forEach(e => seen.set(e.target.id, e.isIntersecting));
        const first = order.find(id => seen.get(id));
        if (first) setActive(first);
      },
      { rootMargin: '-100px 0px -55% 0px' }
    );
    order.forEach(id => {
      const el = refs.current[id];
      if (el) io.observe(el);
    });
    return () => io.disconnect();
  }, [ids]);

  const go = (id: string) => {
    const el = refs.current[id];
    if (!el) return;
    const reduce = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
    el.scrollIntoView({ behavior: reduce ? 'auto' : 'smooth', block: 'start' });
    setActive(id);
  };

  return (
    <div className="briefing">
      <nav className="briefing-outline" aria-label="Story sections">
        <span className="briefing-eyebrow briefing-outline-label pt-0 px-2.5 pb-1.5">
          On this page
        </span>
        {parts.map(p => (
          <button
            key={p.id}
            type="button"
            className={`briefing-outline-item${active === p.id ? ' active' : ''}`}
            aria-current={active === p.id ? 'location' : undefined}
            onClick={() => go(p.id)}
          >
            <span
              className={`briefing-dot w-[7px] h-[7px] [transform:translateY(-1px)] rounded-full shrink-0 bg-(--tp-border) briefing-dot-${p.severity ?? 'none'}`}
              aria-hidden="true"
            />
            <span className="briefing-outline-text">{p.title}</span>
          </button>
        ))}
        {coverage && coverage.total > 0 && (
          <div className="briefing-coverage mt-4.5 pt-3 px-2.5 pb-0 border-t border-t-(--tp-border)">
            <span className="briefing-eyebrow">Coverage</span>
            <CoverageBar counts={coverage.counts} />
            <div className="briefing-coverage-text mt-1.5 text-[0.75rem] leading-[1.5] text-(--tp-text-muted)">
              {coverage.counts.OPEN > 0
                ? `${coverage.counts.OPEN} of ${coverage.total} checks still open.`
                : `All ${coverage.total} checks settled.`}{' '}
              {checks && (
                <button type="button" className="briefing-link" onClick={() => go('story-checked')}>
                  What&apos;s open
                </button>
              )}
            </div>
          </div>
        )}
      </nav>

      <div className="briefing-doc">
        {head}
        {parts.map(p => (
          <section
            key={p.id}
            id={p.id}
            ref={el => {
              refs.current[p.id] = el;
            }}
            className="briefing-part"
            aria-label={p.title}
          >
            {p.node}
          </section>
        ))}
      </div>
    </div>
  );
}
