import { formatClock } from '@/utils/formatters/time';
import { InfoPopover } from '@components/common/InfoPopover';
import { EscapableOverlayTrigger } from '@components/common/EscapableOverlayTrigger';
import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Badge, badgeVariants } from '@/components/ui/badge';
import { Card, CardContent, CardHeader } from '@/components/ui/card';
import type { InvestigationStep } from '@/types';
import { formatBytes } from '@/utils/formatters';
import { cn } from '@/lib/utils';
import { InfoIcon, LightbulbIcon, SearchIcon } from 'lucide-react';
import { Icon } from '@components/common/Icon';

interface InvestigationPanelProps {
  steps: InvestigationStep[];
}

function InvestigationInfo() {
  const popover = (
    <InfoPopover
      id="info-investigation"
      kind="How it works"
      title="Investigation"
      source="the LLM’s queries"
      docs="features/story-mode"
      docsAnchor="investigation-panel"
    >
      <p className="mb-2">
        Before writing the narrative, the LLM analyses the deterministic findings and traffic
        timeline, then generates hypotheses and targeted queries to retrieve real conversation
        evidence from the database.
      </p>
      <p className="mb-2">
        Each query returns the top 10 matching conversations by volume. The LLM uses this evidence
        to confirm or refute its hypotheses in the final narrative.
      </p>
      <p className="mb-0">
        <strong>Limitations:</strong> Query generation is LLM-driven and may not cover every
        finding. Queries cap at 5 per generation.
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
        aria-label="About Investigation"
      >
        <InfoIcon style={{ fontSize: '0.9rem' }} aria-hidden="true" />
      </Button>
    </EscapableOverlayTrigger>
  );
}

const confidenceBadge: Record<string, string> = {
  HIGH: 'bg-danger',
  MEDIUM: 'bg-warning text-foreground',
  LOW: 'bg-secondary',
};

function QueryResultTable({ step }: { step: InvestigationStep }) {
  const [expanded, setExpanded] = useState(false);

  const hasResults = step.conversations.length > 0;

  return (
    <div className="border rounded mb-2">
      <Button
        variant="link"
        className="w-full text-left no-underline p-4 flex items-center justify-between"
        onClick={() => setExpanded(e => !e)}
        type="button"
      >
        <div className="flex items-center gap-2 flex-wrap">
          <Badge variant="secondary" className="font-mono">
            {step.query.id}
          </Badge>
          <span className="font-semibold text-sm">{step.query.label}</span>
          {step.hypothesis && (
            <span
              className={cn(
                badgeVariants({ variant: 'secondary' }),
                `${confidenceBadge[step.hypothesis.confidence] ?? 'bg-secondary'}`
              )}
            >
              {step.hypothesis.confidence}
            </span>
          )}
        </div>
        <div className="flex items-center gap-2 text-muted-foreground text-sm shrink-0 ml-2">
          <span>
            {step.conversationCount} conversation{step.conversationCount !== 1 ? 's' : ''}
          </span>
          <Icon name={expanded ? 'chevron-up' : 'chevron-down'} aria-hidden="true" />
        </div>
      </Button>

      {expanded && (
        <div className="px-4 pb-4">
          {step.hypothesis && (
            <p className="text-muted-foreground text-sm mb-2 italic">
              <LightbulbIcon className="mr-1" aria-hidden="true" />
              {step.hypothesis.hypothesis}
            </p>
          )}

          {!hasResults && (
            <p className="text-muted-foreground text-sm mb-0">No matching conversations found.</p>
          )}

          {hasResults && (
            <>
              <div className="overflow-x-auto">
                <table
                  className="data-table data-table-sm data-table-hover mb-0"
                  style={{ fontSize: '0.78rem' }}
                >
                  <thead className="bg-muted/50">
                    <tr>
                      <th>Source</th>
                      <th>Destination</th>
                      <th>Port</th>
                      <th>Proto</th>
                      <th>App</th>
                      <th>Bytes</th>
                      <th>Start</th>
                      <th>Risks</th>
                    </tr>
                  </thead>
                  <tbody>
                    {step.conversations.map((conv, i) => (
                      <tr key={i}>
                        <td className="font-mono">{conv.srcIp}</td>
                        <td className="font-mono">{conv.dstIp}</td>
                        <td>{conv.dstPort}</td>
                        <td>{conv.protocol}</td>
                        <td>{conv.appName ?? '-'}</td>
                        <td>{conv.totalBytes != null ? formatBytes(conv.totalBytes) : '-'}</td>
                        <td className="text-muted-foreground">
                          {conv.startTime ? formatClock(conv.startTime) : '-'}
                        </td>
                        <td>
                          {conv.flowRisks && conv.flowRisks.length > 0 ? (
                            conv.flowRisks.map(r => (
                              <Badge
                                key={r}
                                variant="danger"
                                className="mr-1"
                                style={{ fontSize: '0.65rem' }}
                              >
                                {r}
                              </Badge>
                            ))
                          ) : (
                            <span className="text-muted-foreground">-</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {step.conversationCount > step.conversations.length && (
                <p className="text-muted-foreground text-sm mt-1 mb-0">
                  Showing top {step.conversations.length} of{' '}
                  {step.conversationCount.toLocaleString()} total matches.
                </p>
              )}
            </>
          )}
        </div>
      )}
    </div>
  );
}

export const InvestigationPanel = ({ steps }: InvestigationPanelProps) => {
  const hypothesisCount = steps.filter(s => s.hypothesis != null).length;
  const withEvidenceCount = steps.filter(s => s.conversationCount > 0).length;

  return (
    <Card>
      <CardHeader className="flex items-center justify-between">
        <h6 className="mb-0 flex items-center">
          <SearchIcon className="mr-2" aria-hidden="true" />
          LLM Investigation
          <InvestigationInfo />
        </h6>
        <div className="flex gap-2">
          <Badge variant="primary">
            {steps.length} quer{steps.length !== 1 ? 'ies' : 'y'}
          </Badge>
          <Badge variant="secondary">
            {hypothesisCount} hypothesis{hypothesisCount !== 1 ? 'es' : ''}
          </Badge>
          <Badge variant="success">{withEvidenceCount} with evidence</Badge>
        </div>
      </CardHeader>
      <CardContent>
        <p className="text-muted-foreground text-sm mb-4">
          The LLM analysed the findings and timeline, then issued {steps.length} targeted quer
          {steps.length !== 1 ? 'ies' : 'y'} to retrieve real conversation evidence before writing
          the narrative.
        </p>
        {steps.map(step => (
          <QueryResultTable key={step.query.id} step={step} />
        ))}
      </CardContent>
    </Card>
  );
};
