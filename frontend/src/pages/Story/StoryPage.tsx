import { formatDateTime } from '@/utils/formatters/time';

import { SideDrawer } from '@components/common/SideDrawer';
import { useState, useEffect, useMemo, useRef, useCallback } from 'react';
import { useNetworkContext } from '@/features/detectionRules/useNetworkContext';
import { Button } from '@/components/ui/button';
import { Card, CardContent } from '@/components/ui/card';
import { Textarea } from '@/components/ui/textarea';
import { Dialog, DialogContent, DialogHeader, DialogTitle } from '@/components/ui/dialog';
import { PermissionLock } from '@components/common/PermissionLock';
import { usePermission } from '@/features/me/useMe';
import { Alert } from '@components/common/Alert';
import { useOutletContext } from 'react-router-dom';
import type {
  Answer,
  CaptureContext,
  CategoryStatus,
  GoalOutcome,
  Honeypots,
  TimelineDataPoint,
} from '@/types';
import type { AnalysisOutletContext } from '@/pages/Analysis/AnalysisPage';
import { timelineService } from '@/features/timeline/services/timelineService';
import { storyService } from '@/features/story/services/storyService';
import {
  AUTO_GRANULARITY_INTERVAL,
  AUTO_GRANULARITY_MAX_DATAPOINTS,
} from '@/features/timeline/constants';
import { StoryProgress } from '@components/story/StoryProgress/StoryProgress';
import { AiJobStatus } from '@components/common/AiJobStatus/AiJobStatus';
import { placeInLine } from '@/features/aiJobs/aiJobText';
import { StorySummary } from '@components/story/StorySummary';
import { StoryBriefing } from '@components/story/StoryBriefing';
import { StoryHowItWorks, StoryPromptSettings } from '@components/story/StoryInfoCard';
import { StoryChat } from '@components/story/StoryChat';
import { ChatLauncher } from '@components/story/StoryChat/ChatLauncher';
import { plural } from '@/utils/formatters';
import { TrafficTimeline } from '@components/timeline/TrafficTimeline';
import { ErrorMessage } from '@components/common/ErrorMessage';
import './StoryPage.css';
import { RepeatIcon, RotateCwIcon, SparklesIcon, TriangleAlertIcon } from 'lucide-react';

const written = (ms: number) => formatDateTime(ms, { year: false, seconds: false });

/**
 * Story mode as one document (canvas Story I): the verdict as the headline with where the checks
 * stand, each part with its point first, its numbers in the margin and its findings under it, the
 * traffic strip carrying the events, then what was tested, what's open and every finding.
 * The chat opens from a round button at the bottom right. Settings live in the Regenerate drawer.
 */
export const StoryPage = () => {
  const { fileId, storyState } = useOutletContext<AnalysisOutletContext>();
  const [networkContext] = useNetworkContext();
  const {
    story,
    generating,
    error,
    contextError,
    setContextError,
    editablePrompt,
    setEditablePrompt,
    elapsedSeconds,
    llmTimeoutMs,
    generateStory: handleGenerateStory,
    additionalContext,
    setAdditionalContext,
    maxFindings,
    setMaxFindings,
    maxRiskMatrix,
    setMaxRiskMatrix,
    totalFindings,
    totalRiskMatrix,
    background,
    job,
    cancelJob,
  } = storyState;

  // Packets over time, kept with the capture they belong to: another capture's bars never show.
  const [timeline, setTimeline] = useState<{ fileId: string; data: TimelineDataPoint[] } | null>(
    null
  );
  const timelineData = useMemo(
    () => (timeline?.fileId === fileId ? timeline.data : []),
    [timeline, fileId]
  );
  const [granularity, setGranularity] = useState<number | 'auto'>('auto');
  const [goals, setGoals] = useState<GoalOutcome[]>([]);
  const [additional, setAdditional] = useState<Answer[]>([]);
  const [categories, setCategories] = useState<CategoryStatus[] | null>(null);
  const [captureContext, setCaptureContext] = useState<CaptureContext | null>(null);
  const [honeypots, setHoneypots] = useState<Honeypots | null>(null);
  // Bumped when an analyst overrides or adds evidence to the capture context or a host's honeypot
  // role, to re-read it.
  const [investigationRev, setInvestigationRev] = useState(0);
  const loadedFileId = useRef<string | null>(null);
  // The capture whose investigation has been read: another capture shows the loading state.
  const [loadedFor, setLoadedFor] = useState<string | null>(null);
  const goalsLoaded = loadedFor === fileId;
  const [showRegenerate, setShowRegenerate] = useState(false);
  const ai = usePermission('ASK_AI');
  const [showHowItWorks, setShowHowItWorks] = useState(false);

  const [chatOpen, setChatOpen] = useState(false);
  const [chatDraft, setChatDraft] = useState<{ text: string; id: number } | null>(null);
  const askInChat = useCallback((text: string) => {
    setChatDraft({ text, id: Date.now() });
    setChatOpen(true);
  }, []);

  // The investigation as reported — every goal with its outcome — so a conclusion reached by
  // following a lead (a beacon classified as a C2 with no IDS rule) shows on its card too.
  useEffect(() => {
    let alive = true;
    // Only a new capture shows the loading state: re-reading after an override keeps the summary
    // (and the modal the analyst is in) on screen.
    const refresh = loadedFileId.current === fileId;
    loadedFileId.current = fileId;
    storyService
      .getInvestigationReport(fileId)
      .then(r => {
        if (!alive) return;
        setGoals(r.goals);
        setAdditional(r.additional);
        setCategories(r.categories ?? null);
        setCaptureContext(r.context ?? null);
        setHoneypots(r.honeypots ?? null);
      })
      .catch(() => {
        // A failed re-read keeps what was shown; only a new capture starts from nothing.
        if (!alive || refresh) return;
        setGoals([]);
        setAdditional([]);
        setCategories(null);
        setCaptureContext(null);
        setHoneypots(null);
      })
      .finally(() => {
        if (alive) setLoadedFor(fileId);
      });
    return () => {
      alive = false;
    };
  }, [fileId, investigationRev]);

  // Packets over time, for the strip under "What happened" and its full chart. A new granularity
  // keeps the old bars up until the new ones arrive.
  useEffect(() => {
    if (!fileId) return;
    let alive = true;
    (granularity === 'auto'
      ? timelineService.getTimelineData(
          fileId,
          AUTO_GRANULARITY_INTERVAL,
          AUTO_GRANULARITY_MAX_DATAPOINTS
        )
      : timelineService.getTimelineData(fileId, granularity)
    )
      .then(data => {
        if (alive) setTimeline({ fileId, data });
      })
      .catch(err => console.error('Failed to load timeline:', err));
    return () => {
      alive = false;
    };
  }, [fileId, granularity]);

  const settings = (
    <StoryPromptSettings
      additionalContext={additionalContext}
      onAdditionalContextChange={setAdditionalContext}
      maxFindings={maxFindings}
      onMaxFindingsChange={setMaxFindings}
      totalFindings={totalFindings}
      maxRiskMatrix={maxRiskMatrix}
      onMaxRiskMatrixChange={setMaxRiskMatrix}
      totalRiskMatrix={totalRiskMatrix}
    />
  );

  // Where the investigation stands needs no model, so it shows before a story is written too.
  const summary = (
    <StorySummary
      fileId={fileId}
      goals={goals}
      additional={additional}
      categories={categories}
      context={captureContext}
      honeypots={honeypots}
      onContextChanged={() => setInvestigationRev(r => r + 1)}
      loading={!goalsLoaded}
    />
  );

  const howItWorks = (
    <Dialog
      open={showHowItWorks}
      onOpenChange={open => {
        if (!open) setShowHowItWorks(false);
      }}
    >
      <DialogContent
        className="sm:max-w-3xl max-h-[90vh] overflow-y-auto"
        aria-describedby={undefined}
      >
        <DialogHeader>
          <DialogTitle>How the story is written</DialogTitle>
        </DialogHeader>
        <div>
          <StoryHowItWorks />
        </div>
      </DialogContent>
    </Dialog>
  );

  const rereadInvestigation = useCallback(() => setInvestigationRev(r => r + 1), []);
  // In the briefing, where the checks stand is one of the story's parts; the counts sit under the
  // headline. Left out when there is nothing to say (StorySummary would render nothing).
  const hasChecks =
    !goalsLoaded ||
    !!categories?.length ||
    additional.length > 0 ||
    goals.some(g => g.answered && g.headline);
  const checks = useMemo(
    () =>
      hasChecks ? (
        <StorySummary
          fileId={fileId}
          goals={goals}
          additional={additional}
          categories={categories}
          context={captureContext}
          honeypots={honeypots}
          onContextChanged={rereadInvestigation}
          loading={!goalsLoaded}
          bare
        />
      ) : undefined,
    [
      hasChecks,
      fileId,
      goals,
      additional,
      categories,
      captureContext,
      honeypots,
      rereadInvestigation,
      goalsLoaded,
    ]
  );

  const trafficChart = useMemo(
    () =>
      timelineData.length > 0 ? (
        <TrafficTimeline
          data={timelineData}
          granularity={granularity}
          onGranularityChange={setGranularity}
        />
      ) : undefined,
    [timelineData, granularity]
  );

  // No story yet, and one is waiting for the model: say where it is in line.
  if (generating && !story && job?.status === 'WAITING') {
    return (
      <div className="story-start">
        {summary}
        <Card className="story-start-card" data-testid="story-waiting">
          <CardContent>
            <span className="story-pill story-pill-writing">Queued</span>
            <h1 className="story-start-title">The story is waiting its turn</h1>
            <p className="text-muted-foreground">
              {job.trigger === 'UPLOAD' ? 'It was asked for when this capture was uploaded. ' : ''}
              The model writes one thing at a time and this is {placeInLine(job.position)}. You can
              leave this page; it shows here when it is ready.
            </p>
            {job.trigger !== 'UPLOAD' && (
              <Button variant="outline" size="sm" onClick={() => cancelJob()}>
                Cancel
              </Button>
            )}
          </CardContent>
        </Card>
      </div>
    );
  }

  if (generating && !story) {
    const timeoutSec = Math.round(llmTimeoutMs / 1000);
    const timeoutLabel = timeoutSec < 60 ? `${timeoutSec}s` : `${Math.round(timeoutSec / 60)} min`;
    return <StoryProgress elapsedSeconds={elapsedSeconds} timeoutLabel={timeoutLabel} />;
  }

  if (contextError && !story) {
    const remaining = contextError.contextLength - contextError.promptTokens;
    return (
      <div className="py-6">
        <Alert variant="danger" className="mb-4">
          <Alert.Heading>
            <TriangleAlertIcon className="mr-2" aria-hidden="true" />
            Prompt Too Large for Model
          </Alert.Heading>
          <p className="mb-0">
            The prompt used <strong>{contextError.promptTokens.toLocaleString()}</strong> tokens but
            the model's context window is{' '}
            <strong>{contextError.contextLength.toLocaleString()}</strong> tokens, leaving only{' '}
            <strong>{remaining.toLocaleString()}</strong> for the response.
          </p>
        </Alert>
        <p className="text-muted-foreground text-sm mb-2">
          Edit the prompt below to reduce its size (e.g. remove findings or aggregates sections),
          then retry:
        </p>
        <Textarea
          className="font-mono mb-4"
          rows={20}
          value={editablePrompt}
          onChange={e => setEditablePrompt(e.target.value)}
        />
        <div className="flex gap-2">
          <Button onClick={() => handleGenerateStory(editablePrompt)} disabled={generating}>
            <RepeatIcon className="mr-2" aria-hidden="true" />
            Retry with edited prompt
          </Button>
          <Button
            variant="outline"
            onClick={() => {
              setContextError(null);
              setEditablePrompt('');
            }}
            disabled={generating}
          >
            Start over
          </Button>
        </div>
      </div>
    );
  }

  if (error && !story) {
    return (
      <ErrorMessage
        title="Failed to Generate Story"
        message={error}
        onRetry={() => handleGenerateStory()}
      />
    );
  }

  // Asked for at upload and still on its way: the page fills in by itself when it lands.
  if (!story && background && background.status !== 'FAILED') {
    return (
      <div className="story-start">
        {summary}
        <Card className="story-start-card" data-testid="story-background">
          <CardContent>
            <span className="story-pill story-pill-writing">
              {background.status === 'QUEUED' ? 'Queued' : 'Writing…'}
            </span>
            <h1 className="story-start-title">
              {background.status === 'QUEUED'
                ? 'The story is waiting its turn'
                : 'The story is being written'}
            </h1>
            <p className="text-muted-foreground mb-0">
              It was asked for when this capture was uploaded and is written in the background, one
              capture at a time. You can leave this page; it shows here when it is ready.
            </p>
          </CardContent>
        </Card>
      </div>
    );
  }

  // The chat is there before a story is: it answers from the findings and its tools (#1161). It
  // opens from the round button at the bottom right, over the page.
  const chat = (
    <ChatLauncher open={chatOpen} onOpenChange={setChatOpen}>
      <StoryChat
        fileId={fileId}
        networkId={networkContext}
        suggestedQuestions={story?.suggestedQuestions}
        hasStory={!!story}
        draft={chatDraft}
        onClose={() => setChatOpen(false)}
      />
    </ChatLauncher>
  );

  if (!story) {
    return (
      <>
        <div className="story-start">
          {summary}
          {background?.status === 'FAILED' && (
            <Alert variant="warning" className="mb-4">
              The story asked for at upload couldn&apos;t be written
              {background.error ? <>: {background.error.replace(/\.?\s*$/, '')}</> : ''}. Try again
              below.
            </Alert>
          )}
          <Card className="story-start-card">
            <CardContent>
              <span className="story-pill">No story yet</span>
              <h1 className="story-start-title">Have the LLM write this capture's story</h1>
              <p className="text-muted-foreground">
                It reads the findings TracePcap measured (not raw packets) and tells you what
                happened, in order, with what to look at next. A few minutes on a local model.{' '}
                <Button
                  variant="link"
                  className="p-0 align-baseline"
                  onClick={() => setShowHowItWorks(true)}
                >
                  How it works
                </Button>
              </p>
              {settings}
              <Button className="mt-4" onClick={() => handleGenerateStory()} disabled={!ai.allowed}>
                <SparklesIcon aria-hidden="true" className="mr-2" />
                Write the story
              </Button>
              <PermissionLock action="ASK_AI" className="ml-2 mt-4" />
            </CardContent>
          </Card>
          {howItWorks}
        </div>
        {chat}
      </>
    );
  }

  const lookups = story.agentSteps?.length ?? 0;
  const head = (
    <>
      <div className="story-head">
        <div className="story-head-text">
          <div className="story-eyebrow">
            Story · written {written(story.generatedAt)}
            {lookups > 0 && <> · {plural(lookups, 'lookup')}</>}
          </div>
          <small className="text-muted-foreground" data-testid="story-rules-scope">
            {story.networkId ? (
              <>
                Uses the shared detection rules and{' '}
                <strong>{story.networkName ?? 'a network'}</strong>'s own.
              </>
            ) : (
              <>
                Uses the shared detection rules. Pick a network under “Custom detection rules” and
                regenerate to include its rules.
              </>
            )}
          </small>
        </div>
        <Button variant="link" size="sm" onClick={() => setShowHowItWorks(true)}>
          How it works
        </Button>
        <Button
          variant="outline"
          size="sm"
          onClick={() => setShowRegenerate(true)}
          disabled={generating || !ai.allowed}
        >
          <RotateCwIcon className={generating ? 'mr-1 animate-spin' : 'mr-1'} aria-hidden="true" />
          {generating ? 'Writing…' : 'Regenerate…'}
        </Button>
        <PermissionLock action="ASK_AI" />
      </div>
      {error && (
        <Alert variant="danger" className="py-2 mb-4">
          <TriangleAlertIcon aria-hidden="true" className="mr-2" />
          {error}
        </Alert>
      )}
      {generating && job && (
        <AiJobStatus
          job={job}
          doing="Rewriting the story"
          whenDone="The new story replaces this one when it's ready."
          onCancel={() => cancelJob()}
        />
      )}
    </>
  );

  return (
    <div className="story-page">
      <StoryBriefing
        story={story}
        categories={categories}
        head={head}
        checks={checks}
        traffic={timelineData}
        trafficChart={trafficChart}
        onAsk={askInChat}
      />
      {chat}

      <SideDrawer
        show={showRegenerate}
        onHide={() => setShowRegenerate(false)}
        title="Regenerate the story"
        titleId="regenerate-story-title"
        wide
        footer={
          <>
            <Button variant="outline" onClick={() => setShowRegenerate(false)}>
              Cancel
            </Button>
            <Button
              onClick={() => {
                setShowRegenerate(false);
                handleGenerateStory();
              }}
            >
              Regenerate
            </Button>
          </>
        }
      >
        <p className="text-muted-foreground text-sm mb-0">
          The LLM writes the story again from the current findings. Tell it anything it can't see,
          or lower the limits if the last attempt ran out of context.
        </p>
        {settings}
      </SideDrawer>
      {howItWorks}
    </div>
  );
};
