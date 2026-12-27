import { useEffect, useState } from 'react';
import { RotateCwIcon, SettingsIcon, SparklesIcon, TriangleAlertIcon } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Alert } from '@components/common/Alert';
import { AiJobStatus } from '@components/common/AiJobStatus/AiJobStatus';
import { PermissionLock } from '@components/common/PermissionLock';
import { SourceTag } from '@components/common/SourceTag';
import { Spinner } from '@components/common/Spinner/Spinner';
import { StoryBriefing } from '@components/story/StoryBriefing';
import { CaptureSpanSlider } from '@/components/monitor/CaptureSpanSlider/CaptureSpanSlider';
import { aiJobsService } from '@/features/aiJobs/aiJobsService';
import { useAiJob } from '@/features/aiJobs/useAiJob';
import { usePermission } from '@/features/me/useMe';
import { networkStoryService } from '@/features/monitor/services/networkStoryService';
import type { NetworkStory } from '@/features/monitor/types/networkStory.types';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import type { CaptureSpan } from '@/features/monitor/utils/timelineMap';
import type { InsightAudience, InsightFocus } from '@/features/insights/types/insights.types';
import type { Story } from '@/types';
import { formatDateTime } from '@/utils/formatters/time';
import { StoryOptions } from './StoryOptions';
import { AUDIENCE_OPTIONS, FOCUS_OPTIONS, labelOf, rangeLabel } from './storyText';

/** The stored story as the Analysis briefing reads it: no capture of its own, no ATT&CK block. */
function asStory(s: NetworkStory): Story {
  const c = s.story ?? {};
  // The backend normalises the model's reply; this keeps a story stored before it from crashing.
  const list = <T,>(v: unknown): T[] =>
    Array.isArray(v) ? (v.filter(x => x && typeof x === 'object') as T[]) : [];
  return {
    ...c,
    id: s.id,
    fileId: '',
    generatedAt: new Date(s.generatedAt).getTime(),
    narrative: list<Story['narrative'][number]>(c.narrative).map(n => ({
      ...n,
      title: n.title ?? '',
    })),
    highlights: list<Story['highlights'][number]>(c.highlights),
    timeline: list<Story['timeline'][number]>(c.timeline).filter(
      e => e.timestamp == null || typeof e.timestamp === 'number'
    ),
  } as Story;
}

/**
 * The network's story over a range of its captures (the Monitor Story tab): the same story as
 * Analysis mode's, of how the network changed, written by the AI after it tests hypotheses with
 * the network's tools held to the range. The whole timeline by default; one capture covers what
 * that capture's changes mean.
 */
export function NetworkStoryTab({
  networkId,
  ordered,
  initial,
  onWritten,
}: {
  networkId: string;
  /** The network's captures, oldest first. */
  ordered: NetworkSnapshot[];
  /** A range to open on (from a capture's "Story of this capture"), as capture ids. */
  initial?: { from?: string | null; to?: string | null };
  /** Called when a story is written, so Overview's summary shows it. */
  onWritten?: (story: NetworkStory) => void;
}) {
  const last = Math.max(0, ordered.length - 1);
  const indexOf = (id?: string | null, fallback = 0) => {
    const i = id ? ordered.findIndex(s => s.id === id) : -1;
    return i >= 0 ? i : fallback;
  };
  const [picked, setPicked] = useState<CaptureSpan | null>(null);
  // From the link it was opened with until the slider moves; kept inside the captures there are now.
  const wanted = picked ?? { from: indexOf(initial?.from, 0), to: indexOf(initial?.to, last) };
  const spanFrom = Math.min(wanted.from, last);
  const span: CaptureSpan = { from: spanFrom, to: Math.max(spanFrom, Math.min(wanted.to, last)) };
  const fromId = ordered[span.from]?.id;
  const toId = ordered[span.to]?.id;

  const [audience, setAudience] = useState<InsightAudience>('TECHNICAL');
  const [focus, setFocus] = useState<InsightFocus>('SECURITY');
  const [showOptions, setShowOptions] = useState(false);
  const [loaded, setLoaded] = useState<{ key: string; story: NetworkStory | null } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const ai = usePermission('ASK_AI');
  const key = `${fromId}|${toId}`;

  useEffect(() => {
    if (!fromId || !toId) return;
    let alive = true;
    networkStoryService
      .latest(networkId, { from: fromId, to: toId })
      .then(story => alive && setLoaded({ key, story }))
      .catch(() => alive && setLoaded({ key, story: null }));
    return () => {
      alive = false;
    };
  }, [networkId, fromId, toId, key]);

  // Written in the background (minutes on a local model). Each range is its own job (its key is
  // "first:last" capture ids), so the tab follows the one for the range it shows, and another
  // range can be written meanwhile.
  const job = useAiJob<NetworkStory>(
    'NETWORK_STORY',
    networkId,
    {
      onDone: story => {
        if (!story) return;
        if (`${story.fromSnapshotId}|${story.toSnapshotId}` === key) setLoaded({ key, story });
        onWritten?.(story);
      },
      onFailed: j => setError(j.error?.message ?? "The story couldn't be written."),
    },
    fromId && toId ? `${fromId}:${toId}` : null
  );
  const generate = async () => {
    setError(null);
    try {
      await job.start(() =>
        aiJobsService.startNetworkStory(networkId, {
          fromSnapshotId: fromId,
          toSnapshotId: toId,
          audience,
          focus,
        })
      );
    } catch {
      setError("Couldn't start the story. Check that the LLM server is reachable.");
    }
  };

  if (ordered.length === 0) {
    return (
      <p className="text-muted-foreground">Add a capture to this network to write its story.</p>
    );
  }
  const story = loaded?.key === key ? loaded.story : undefined;
  const label = rangeLabel(span.from + 1, span.to + 1);
  const writing = job.active;
  // Captures added inside the range since it was written: the story doesn't cover them.
  const missing = story ? span.to - span.from + 1 - story.snapshotCount : 0;

  const head = story && (
    <div className="flex items-center gap-3 flex-wrap mb-2 text-sm text-muted-foreground">
      <span data-testid="network-story-head">
        The story of {label}, written {formatDateTime(story.generatedAt)}
        {' · '}
        {labelOf(AUDIENCE_OPTIONS, story.audience)}, {labelOf(FOCUS_OPTIONS, story.focus)}
      </span>
      {missing > 0 && (
        <span className="text-warning">
          {missing === 1 ? 'A capture was' : `${missing} captures were`} added inside this range
          since: regenerate to include {missing === 1 ? 'it' : 'them'}.
        </span>
      )}
    </div>
  );

  return (
    <div className="flex flex-col gap-4" data-testid="network-story-tab">
      <Card>
        <CardContent>
          <div className="flex items-center gap-2 flex-wrap mb-2">
            <h2 className="h6 mb-0">Story</h2>
            <SourceTag
              id="network-story-info"
              kind="How it works"
              source="the LLM, testing hypotheses with read-only lookups"
              title="The network's story"
              docs="features/network-monitor"
            >
              <p className="mb-2">
                The AI first investigates the captures you pick: it forms hypotheses about what
                changed, tests them by looking up the changes, the devices and what they did inside
                each capture, and keeps to the range. Then it writes the story from the change
                events, your external events, roles and notes, and what the investigation found.
              </p>
              <p className="mb-0">
                Pick one capture for what its changes mean, or the whole timeline (the default) for
                how the network got here. Each range keeps its own latest story.
              </p>
            </SourceTag>
            <span className="text-sm text-muted-foreground">{label}</span>
            <div className="ml-auto flex items-center gap-2">
              <Button variant="link" size="sm" onClick={() => setShowOptions(v => !v)}>
                <SettingsIcon className="mr-1" aria-hidden="true" />
                Options
              </Button>
              <Button
                size="sm"
                variant={story ? 'outline' : 'default'}
                onClick={generate}
                disabled={writing || !ai.allowed || !fromId}
              >
                {story ? (
                  <RotateCwIcon
                    className={writing ? 'mr-1 animate-spin' : 'mr-1'}
                    aria-hidden="true"
                  />
                ) : (
                  <SparklesIcon className="mr-1" aria-hidden="true" />
                )}
                {writing ? 'Writing…' : story ? 'Regenerate' : 'Write the story'}
              </Button>
              <PermissionLock action="ASK_AI" />
            </div>
          </div>
          {ordered.length > 1 && (
            <CaptureSpanSlider ordered={ordered} span={span} onChange={setPicked} />
          )}
          {showOptions && (
            <div className="mt-3">
              <StoryOptions
                audience={audience}
                focus={focus}
                onAudience={setAudience}
                onFocus={setFocus}
              />
            </div>
          )}
        </CardContent>
      </Card>

      {error && (
        <Alert variant="danger" className="py-2">
          <TriangleAlertIcon aria-hidden="true" className="mr-2" />
          {error}
        </Alert>
      )}
      {writing && job.job && (
        <AiJobStatus
          job={job.job}
          doing={`Writing the story of ${label}`}
          whenDone={
            story
              ? 'The new story replaces this one when it is ready.'
              : 'It shows here when it is ready.'
          }
          onCancel={() => {
            job.cancel().catch(() => setError("Couldn't cancel it."));
          }}
        />
      )}

      {story === undefined ? (
        <div className="text-center py-6">
          <Spinner animation="border" className="text-primary" />
        </div>
      ) : story === null ? (
        !writing && (
          <p className="text-muted-foreground text-center py-6" data-testid="network-story-empty">
            No story for {label} yet. <strong>Write the story</strong> to have the AI investigate
            these captures and tell how the network changed.
          </p>
        )
      ) : story.status === 'FAILED' ? (
        <Alert variant="danger">
          <strong>The story couldn't be written:</strong> {story.errorMessage ?? 'unknown error'}
        </Alert>
      ) : (
        <>
          <StoryBriefing story={asStory(story)} categories={null} head={head} />
          <Correlations story={story} />
        </>
      )}
    </div>
  );
}

/** The analyst's external events, each linked to the change it explains. */
function Correlations({ story }: { story: NetworkStory }) {
  const rows = story.story?.correlations ?? [];
  if (rows.length === 0) return null;
  return (
    <Card data-testid="network-story-correlations">
      <CardContent>
        <h3 className="h6 mb-3">Your external events and the changes they explain</h3>
        <ul className="flex flex-col gap-3">
          {rows.map((c, i) => (
            <li key={i} className="border-l-2 border-primary pl-3">
              <div className="font-semibold text-sm">{c.externalEvent}</div>
              <div className="text-sm">{c.networkChange}</div>
              <div className="text-sm text-muted-foreground">{c.explanation}</div>
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}
