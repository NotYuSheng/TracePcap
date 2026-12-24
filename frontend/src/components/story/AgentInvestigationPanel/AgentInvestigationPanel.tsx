import { Button } from '@/components/ui/button';
import { Badge, type BadgeVariant } from '@/components/ui/badge';
import { Card, CardContent, CardHeader } from '@/components/ui/card';
import { InfoPopover } from '@components/common/InfoPopover';
import { EscapableOverlayTrigger } from '@components/common/EscapableOverlayTrigger';
import { ChatSteps } from '@components/story/StoryChat/ChatSteps';
import type { AgentHypothesis } from '@/types';
import type { ChatStep } from '@/features/chat/chatService';
import { plural } from '@/utils/formatters';
import { InfoIcon, SearchIcon } from 'lucide-react';
import { Icon } from '@components/common/Icon';

interface AgentInvestigationPanelProps {
  hypotheses: AgentHypothesis[];
  steps: ChatStep[];
  /** Why the agent stopped: answered, rounds, calls, time or error. */
  stopped?: string | null;
  /** What it investigated: one capture's story, or a monitored network's changes (#626). */
  about?: 'story' | 'network';
}

const STATUS: Record<string, { bg: BadgeVariant; label: string; icon: string }> = {
  // Neutral colours: a supported hypothesis can be benign ("it's the nightly backup").
  SUPPORTED: { bg: 'primary', label: 'Supported', icon: 'bi-check-circle' },
  REFUTED: { bg: 'secondary', label: 'Ruled out', icon: 'bi-x-circle' },
  OPEN: { bg: 'light', label: 'Open', icon: 'bi-question-circle' },
};

const STOPPED: Record<string, string> = {
  rounds: 'It reached its limit on rounds of lookups.',
  calls: 'It reached its limit on lookups.',
  time: 'It ran out of time, so some hypotheses may be unexamined.',
  error: 'It was cut short by an error; what it found before that is kept.',
  context: "Its lookups filled the model's context, so it stopped there; what it found is kept.",
};

function AgentInfo({ about }: { about: 'story' | 'network' }) {
  const popover = (
    <InfoPopover
      id="info-agent-investigation"
      kind="How it works"
      title="Investigation"
      source="the LLM, using read-only lookups"
      docs={about === 'network' ? 'features/network-monitor' : 'features/story-mode'}
      docsAnchor={about === 'network' ? 'how-it-investigates' : 'investigation-panel'}
    >
      {about === 'network' ? (
        <p className="mb-2">
          Before writing the insight, the model forms hypotheses about what changed across the
          snapshots, then tests them with read-only lookups: the changes, the snapshots, the
          devices, and a look inside one snapshot's capture (a host, its conversations, IDS alerts,
          files). Each result decides its next look.
        </p>
      ) : (
        <p className="mb-2">
          Before writing the story, the model forms hypotheses from the deterministic findings, then
          tests them with the same read-only lookups the capture chat uses: hosts, conversations,
          DNS, IDS alerts, files, traffic over time. Each result decides its next look.
        </p>
      )}
      <p className="mb-0">
        It stops when the hypotheses are settled or a limit is reached (rounds, lookups, time). The
        deterministic findings still win where they disagree.
      </p>
    </InfoPopover>
  );
  return (
    <EscapableOverlayTrigger trigger="click" placement="right" overlay={popover}>
      <Button
        variant="link"
        type="button"
        className="p-0 text-muted-foreground ml-2"
        style={{ lineHeight: 1 }}
        aria-label="About the investigation"
      >
        <InfoIcon style={{ fontSize: '0.9rem' }} aria-hidden="true" />
      </Button>
    </EscapableOverlayTrigger>
  );
}

/** The story's investigation (#622): the hypotheses the agent tested, what it concluded, its lookups. */
export function AgentInvestigationPanel({
  hypotheses,
  steps,
  stopped,
  about = 'story',
}: AgentInvestigationPanelProps) {
  const totalMs = steps.reduce((sum, s) => sum + (s.ms ?? 0), 0);
  return (
    <Card data-testid="agent-investigation">
      <CardHeader className="flex items-center justify-between">
        <h6 className="mb-0 flex items-center">
          <SearchIcon aria-hidden="true" className="mr-2" />
          LLM investigation
          <AgentInfo about={about} />
        </h6>
        <div className="flex gap-2">
          <Badge variant="secondary">{plural(hypotheses.length, 'hypothesis', 'hypotheses')}</Badge>
          <Badge variant="primary">{plural(steps.length, 'lookup')}</Badge>
        </div>
      </CardHeader>
      <CardContent>
        {stopped && STOPPED[stopped] && (
          <p className="text-sm text-muted-foreground mb-4">{STOPPED[stopped]}</p>
        )}
        {hypotheses.length > 0 && (
          <ul className="list-none pl-0 mb-4">
            {hypotheses.map((h, i) => {
              const s = STATUS[h.status] ?? STATUS.OPEN;
              return (
                <li key={i} className="mb-2">
                  <Badge variant={s.bg} className="mr-2">
                    <Icon name={s.icon} aria-hidden="true" className="mr-1" />
                    {s.label}
                  </Badge>
                  <span className="text-muted-foreground text-sm mr-2">
                    {h.confidence.toLowerCase()} confidence
                  </span>
                  <span>{h.hypothesis}</span>
                  {h.evidence && (
                    <div className="text-sm text-muted-foreground ml-1 mt-1">{h.evidence}</div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
        <ChatSteps steps={steps} running={false} elapsedMs={totalMs} />
      </CardContent>
    </Card>
  );
}
