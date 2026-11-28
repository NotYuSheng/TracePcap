import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import type { AgentHypothesis, CategoryStatus, NarrativeSection, Story, StoryTimelineEvent } from '@/types';
import { plural } from '@/utils/formatters';
import { renderNarrative } from './renderNarrative';
import { eventClock } from './eventClock';
import './StoryBriefing.css';

type Severity = 'critical' | 'suspicious' | 'normal';

interface StoryBriefingProps {
  story: Story;
  /** The investigation's categories, for the outline's coverage bar. */
  categories: CategoryStatus[] | null;
  /** The row above the headline: when it was written, the rules it used, Regenerate. */
  head: ReactNode;
  /** Where the investigation stands (StorySummary), shown as "What was checked". */
  coverage: ReactNode;
  /** The evidence tabs; omitted when there is none. */
  evidence?: ReactNode;
  /** Opens the chat with this text ready to send. */
  onAsk: (prompt: string) => void;
  /** Opens the evidence on the investigation's lookups. */
  onShowLookups?: () => void;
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

/** The narrative's retelling of the ruled-out explanations, which the prompt titles this way. */
const ALTERNATIVES = /^alternatives?( explanations?)? (considered|ruled out)/i;

/** A part's severity: the model's, else an anomaly section reads as suspicious. */
const partSeverity = (s: NarrativeSection): Severity | null =>
  s.severity ?? (s.type === 'anomaly' ? 'suspicious' : null);

const RANK: Record<Severity, number> = { normal: 0, suspicious: 1, critical: 2 };

const HYPOTHESIS: Record<AgentHypothesis['status'], string> = {
  SUPPORTED: 'Supported',
  REFUTED: 'Ruled out',
  OPEN: 'Open',
};

/** The viewer's zone as a short name ("GMT+8"), to say which clock the times are on. */
const zoneName = () =>
  new Intl.DateTimeFormat('en-GB', { timeZoneName: 'short' })
    .formatToParts(new Date())
    .find(p => p.type === 'timeZoneName')?.value ?? 'local';

const localDay = (ms: number) => {
  const d = new Date(ms);
  return `${d.getFullYear()}-${d.getMonth()}-${d.getDate()}`;
};

const sectionId = (title: string, i: number) =>
  `story-${title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'part'}-${i}`;

function worst(levels: (Severity | null | undefined)[]): Severity | null {
  let w: Severity | null = null;
  for (const l of levels) if (l && (!w || RANK[l] > RANK[w])) w = l;
  return w;
}

/** The numbers a section rests on and the hosts it names, beside its text. */
function Margin({ section, onAsk }: { section: NarrativeSection; onAsk: () => void }) {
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
            <span key={i} className="briefing-mono">{h}</span>
          ))}
        </div>
      )}
      <button type="button" className="briefing-ask" onClick={onAsk}>
        Ask about this section <span aria-hidden="true">→</span>
      </button>
    </aside>
  );
}

function Events({ events }: { events: StoryTimelineEvent[] }) {
  const timed = events.every(e => e.timestamp != null);
  // Sort only when every event has a time; otherwise keep the order the story gave them.
  const ordered = timed ? [...events].sort((a, b) => (a.timestamp ?? 0) - (b.timestamp ?? 0)) : events;
  const days = new Set(ordered.filter(e => e.timestamp != null).map(e => localDay(e.timestamp as number)));
  const withDate = days.size > 1;
  return (
    <ol className="briefing-events">
      {ordered.map((e, i) => (
        <li key={i} className={`briefing-event briefing-event-${e.type}`}>
          {e.timestamp != null ? (
            <time className="briefing-event-time" dateTime={new Date(e.timestamp).toISOString()}>
              {eventClock(e.timestamp, withDate)}
            </time>
          ) : (
            <span className="briefing-event-time" aria-hidden="true" />
          )}
          <div className="briefing-event-body">
            <div className="briefing-event-title">
              {e.title}
              {SEVERITY_LABEL[e.type] && (
                <span className={`briefing-tag briefing-tag-${e.type}`}>{SEVERITY_LABEL[e.type]}</span>
              )}
            </div>
            {e.description && <div className="briefing-event-text">{renderNarrative(e.description)}</div>}
          </div>
        </li>
      ))}
    </ol>
  );
}

/** Where the outline's coverage bar stands: answered, ruled out, open, not observable. */
function Coverage({ categories, onShow }: { categories: CategoryStatus[]; onShow: () => void }) {
  const count = (s: CategoryStatus['status']) => categories.filter(c => c.status === s).length;
  const parts = [
    { key: 'answered', n: count('ANSWERED') },
    { key: 'out', n: count('RULED_OUT') },
    { key: 'open', n: count('OPEN') },
    { key: 'none', n: count('NOT_OBSERVABLE') },
  ];
  const open = parts[2].n;
  return (
    <div className="briefing-coverage">
      <span className="briefing-eyebrow">Coverage</span>
      <div
        className="briefing-coverage-bar"
        role="img"
        aria-label={`${parts[0].n} answered, ${parts[1].n} ruled out, ${open} open, ${parts[3].n} not observable`}
      >
        {parts.map(p =>
          p.n > 0 ? <span key={p.key} className={`briefing-cov-${p.key}`} style={{ flexGrow: p.n }} /> : null
        )}
      </div>
      <div className="briefing-coverage-text">
        {open > 0 ? `${open} of ${categories.length} checks still open.` : `All ${categories.length} checks settled.`}{' '}
        <button type="button" className="briefing-link" onClick={onShow}>
          Show all
        </button>
      </div>
    </div>
  );
}

/**
 * The story as a briefing you read down (canvas Story H): an outline with each part's severity on
 * the left; the verdict as the headline; each part opens with its point in one sentence before the
 * detail, with the numbers it rests on in the margin. Stories written before the model gave
 * headlines and ledes still read: the summary leads, and parts without a lede show their text.
 */
export function StoryBriefing({ story, categories, head, coverage, evidence, onAsk, onShowLookups }: StoryBriefingProps) {
  const hypotheses = story.agentHypotheses ?? NO_HYPOTHESES;
  const lookups = story.agentSteps?.length ?? 0;

  const parts = useMemo<Part[]>(() => {
    const sections = story.narrative ?? [];
    const summaryIndex = sections.findIndex(s => s.type === 'summary');
    const summary = summaryIndex >= 0 ? sections[summaryIndex] : null;
    // The investigation's own verdicts replace the narrative's retelling of them.
    const rest = sections.filter(
      (s, i) => i !== summaryIndex && !(hypotheses.length > 0 && ALTERNATIVES.test(s.title.trim()))
    );
    const events = story.timeline ?? [];
    const verdictSeverity = worst([
      ...sections.map(partSeverity),
      ...events.map(e => e.type),
    ]);
    const ask = (title: string) => () => onAsk(`About "${title}": `);

    const out: Part[] = [];
    out.push({
      id: 'story-verdict',
      title: 'Verdict',
      severity: verdictSeverity,
      node: (
        <div className="briefing-sec briefing-verdict">
          <div className="briefing-text">
            {verdictSeverity && verdictSeverity !== 'normal' && (
              <span className={`briefing-tag briefing-tag-${verdictSeverity}`}>{SEVERITY_LABEL[verdictSeverity]}</span>
            )}
            <h1 className="briefing-headline">{story.headline ?? summary?.lede ?? 'What this capture shows'}</h1>
            {story.headline && summary?.lede && <p className="briefing-lede">{summary.lede}</p>}
            {summary && <div className="briefing-body">{renderNarrative(summary.content)}</div>}
          </div>
          {summary && <Margin section={summary} onAsk={ask('the summary')} />}
        </div>
      ),
    });

    if (events.length > 0) {
      out.push({
        id: 'story-what-happened',
        title: 'What happened',
        severity: worst(events.map(e => e.type)),
        node: (
          <div className="briefing-sec">
            <div className="briefing-text">
              <h2 className="briefing-h">What happened</h2>
              <Events events={events} />
            </div>
            <aside className="briefing-margin">
              <div className="briefing-mnote">
                <span className="briefing-eyebrow">Times</span>
                Your local time ({zoneName()})
              </div>
            </aside>
          </div>
        ),
      });
    }

    rest.forEach((s, i) => {
      out.push({
        id: sectionId(s.title, i),
        title: s.title,
        severity: partSeverity(s),
        node: (
          <div className={`briefing-sec briefing-sec-${s.type}`}>
            <div className="briefing-text">
              <h2 className="briefing-h">{s.title}</h2>
              {s.lede && <p className="briefing-lede">{s.lede}</p>}
              <div className="briefing-body">{renderNarrative(s.content)}</div>
            </div>
            <Margin section={s} onAsk={ask(s.title)} />
          </div>
        ),
      });
    });

    if (hypotheses.length > 0) {
      out.push({
        id: 'story-tested',
        title: 'What was tested',
        node: (
          <div className="briefing-sec">
            <div className="briefing-text">
              <h2 className="briefing-h">What was tested</h2>
              <p className="briefing-lede">
                The investigation checked {plural(hypotheses.length, 'explanation')} against the capture.
              </p>
              <ul className="briefing-hyps">
                {hypotheses.map((h, i) => (
                  <li key={i} className="briefing-hyp">
                    <span className={`briefing-tag briefing-hyp-${h.status.toLowerCase()}`}>{HYPOTHESIS[h.status]}</span>
                    <div>
                      <div className="briefing-hyp-text">{h.hypothesis}</div>
                      {h.evidence && <div className="briefing-hyp-evidence">{h.evidence}</div>}
                    </div>
                  </li>
                ))}
              </ul>
            </div>
            <aside className="briefing-margin">
              {lookups > 0 && (
                <div className="briefing-mnote">
                  <b>{plural(lookups, 'lookup')}</b>
                  {story.agentStopped && story.agentStopped !== 'answered' ? 'stopped at a limit' : 'until it was settled'}
                </div>
              )}
              {onShowLookups && (
                <button type="button" className="briefing-ask" onClick={onShowLookups}>
                  See each lookup <span aria-hidden="true">→</span>
                </button>
              )}
            </aside>
          </div>
        ),
      });
    }

    out.push({
      id: 'story-checked',
      title: 'What was checked',
      node: (
        <div className="briefing-sec briefing-sec-wide">
          <h2 className="briefing-h">What was checked</h2>
          {coverage}
        </div>
      ),
    });

    if (evidence) {
      out.push({
        id: 'story-evidence',
        title: 'Evidence',
        node: (
          <div className="briefing-sec briefing-sec-wide">
            <h2 className="briefing-h">Evidence</h2>
            {evidence}
          </div>
        ),
      });
    }
    return out;
  }, [story, hypotheses, lookups, coverage, evidence, onAsk, onShowLookups]);

  // The outline marks the part being read: the last one whose top has passed under the header.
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
        <span className="briefing-eyebrow briefing-outline-label">On this page</span>
        {parts.map(p => (
          <button
            key={p.id}
            type="button"
            className={`briefing-outline-item${active === p.id ? ' active' : ''}`}
            aria-current={active === p.id ? 'location' : undefined}
            onClick={() => go(p.id)}
          >
            <span className={`briefing-dot briefing-dot-${p.severity ?? 'none'}`} aria-hidden="true" />
            <span className="briefing-outline-text">{p.title}</span>
          </button>
        ))}
        {categories && categories.length > 0 && <Coverage categories={categories} onShow={() => go('story-checked')} />}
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
