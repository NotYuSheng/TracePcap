import { formatDateTime } from '@/utils/formatters/time';
import { useState } from 'react';
import { Button, buttonVariants } from '@/components/ui/button';
import { Badge, badgeVariants, type BadgeVariant } from '@/components/ui/badge';
import { PermissionLock } from '@components/common/PermissionLock';
import { usePermission } from '@/features/me/useMe';
import { Alert } from '@components/common/Alert';
import { Spinner } from '@components/common/Spinner/Spinner';
import type {
  NetworkInsight,
  InsightAudience,
  InsightFocus,
  InsightOptions,
} from '@/features/insights/types/insights.types';
import { AiJobStatus } from '@components/common/AiJobStatus/AiJobStatus';
import { isActive, type AiJob } from '@/features/aiJobs/aiJobs.types';
import { AgentInvestigationPanel } from '@components/story/AgentInvestigationPanel/AgentInvestigationPanel';
import { cn } from '@/lib/utils';
import { CHECK_BOX_CLASS } from '@components/common/Check';
import {
  LightbulbIcon,
  LinkIcon,
  OctagonAlertIcon,
  SparklesIcon,
  SquareCheckIcon,
  TriangleAlertIcon,
} from 'lucide-react';
import { Icon } from '@components/common/Icon';

interface NetworkInsightsPanelProps {
  insight: NetworkInsight | null;
  llmAvailable: boolean;
  onGenerate: (options: InsightOptions) => Promise<void>;
  /**
   * When generating runs in the background: the job, shown here while it waits or runs. Without
   * it, generating waits on onGenerate as before.
   */
  job?: AiJob | null;
  onCancelJob?: () => Promise<void>;
}

const SEVERITY_VARIANT: Record<string, BadgeVariant> = {
  HIGH: 'danger',
  MEDIUM: 'warning',
  LOW: 'info',
};

const AUDIENCE_OPTIONS: { value: InsightAudience; label: string; desc: string }[] = [
  {
    value: 'TECHNICAL',
    label: 'Technical',
    desc: 'IPs, MACs, protocol names verbatim — for active investigators',
  },
  { value: 'EXECUTIVE', label: 'Executive', desc: 'Plain English, business impact — no jargon' },
  { value: 'OT', label: 'OT / ICS', desc: 'Framed around operational & industrial impact' },
];

const FOCUS_OPTIONS: { value: InsightFocus; label: string; desc: string }[] = [
  {
    value: 'SECURITY',
    label: 'Security',
    desc: 'Suspicious patterns, ARP spoofing, lateral movement leads',
  },
  {
    value: 'OPERATIONAL',
    label: 'Operational',
    desc: 'Expected vs unexpected from a network ops perspective',
  },
  {
    value: 'COMPLIANCE',
    label: 'Compliance',
    desc: 'Baseline deviations, reviewed vs unreviewed events',
  },
];

const AUDIENCE_LABELS: Record<string, string> = {
  TECHNICAL: 'Technical',
  EXECUTIVE: 'Executive',
  OT: 'OT / ICS',
};
const FOCUS_LABELS: Record<string, string> = {
  SECURITY: 'Security',
  OPERATIONAL: 'Operational',
  COMPLIANCE: 'Compliance',
};

export const NetworkInsightsPanel = ({
  insight,
  llmAvailable,
  onGenerate,
  job,
  onCancelJob,
}: NetworkInsightsPanelProps) => {
  const [starting, setStarting] = useState(false);
  const ai = usePermission('ASK_AI');
  const jobActive = isActive(job);
  const generating = starting || jobActive;
  const [error, setError] = useState<string | null>(null);
  const [showOptions, setShowOptions] = useState(false);
  const [audience, setAudience] = useState<InsightAudience>('TECHNICAL');
  const [focus, setFocus] = useState<InsightFocus>('SECURITY');

  const handleGenerate = async () => {
    setStarting(true);
    setError(null);
    try {
      await onGenerate({ audience, focus });
    } catch {
      setError('Failed to generate insights. Check that the LLM server is reachable.');
    } finally {
      setStarting(false);
    }
  };

  return (
    <div>
      {!llmAvailable && (
        <Alert variant="warning" className="py-2 text-sm mb-4">
          <TriangleAlertIcon className="mr-1" aria-hidden="true" />
          No LLM server configured. Set <code>LLM_BASE_URL</code> in your environment to enable
          AI-generated insights.
        </Alert>
      )}

      {/* Controls row */}
      <div className="flex items-center justify-between mb-4 gap-2 flex-wrap">
        <button
          type="button"
          className={cn(
            buttonVariants({ variant: 'link', size: 'sm' }),
            'p-0 text-muted-foreground flex items-center gap-1'
          )}
          style={{ fontSize: '0.82rem', textDecoration: 'none' }}
          onClick={() => setShowOptions(v => !v)}
        >
          <Icon name={showOptions ? 'gear-fill' : 'gear'} aria-hidden="true" />
          Options
          {(audience !== 'TECHNICAL' || focus !== 'SECURITY') && (
            <span
              className={cn(badgeVariants({ variant: 'default' }), 'bg-primary ml-1')}
              style={{ fontSize: '0.6rem' }}
            >
              custom
            </span>
          )}
          <Icon
            name={showOptions ? 'chevron-up' : 'chevron-down'}
            className="ml-1"
            style={{ fontSize: '0.7rem' }}
            aria-hidden="true"
          />
        </button>

        <Button
          size="sm"
          variant={insight ? 'outline' : 'default'}
          onClick={handleGenerate}
          disabled={generating || !llmAvailable || !ai.allowed}
        >
          {generating ? (
            <>
              <Spinner animation="border" size="sm" className="mr-1" />
              {job?.status === 'WAITING' ? 'Queued…' : 'Generating…'}
            </>
          ) : (
            <>
              <SparklesIcon className="mr-1" aria-hidden="true" />
              {insight ? 'Regenerate' : 'Generate Insights'}
            </>
          )}
        </Button>
        <PermissionLock action="ASK_AI" className="ml-1 self-center" />
      </div>

      {/* Options panel */}
      {showOptions && (
        <div className="border rounded p-4 mb-4 bg-muted" style={{ fontSize: '0.85rem' }}>
          <div className="grid grid-cols-12 gap-4">
            <div className="col-span-12 sm:col-span-6">
              <div
                className="font-semibold mb-2 text-muted-foreground"
                style={{ fontSize: '0.78rem', textTransform: 'uppercase', letterSpacing: '0.04em' }}
              >
                Audience
              </div>
              <div className="flex flex-col gap-1">
                {AUDIENCE_OPTIONS.map(opt => (
                  <label
                    key={opt.value}
                    className={`flex items-start gap-2 p-2 rounded border ${audience === opt.value ? 'border-primary bg-white' : 'border-transparent'}`}
                    style={{ cursor: 'pointer' }}
                  >
                    <input
                      type="radio"
                      name="insight-audience"
                      className={cn(CHECK_BOX_CLASS, 'mt-1')}
                      checked={audience === opt.value}
                      onChange={() => setAudience(opt.value)}
                    />
                    <div>
                      <div className="font-semibold">{opt.label}</div>
                      <div className="text-muted-foreground" style={{ fontSize: '0.75rem' }}>
                        {opt.desc}
                      </div>
                    </div>
                  </label>
                ))}
              </div>
            </div>
            <div className="col-span-12 sm:col-span-6">
              <div
                className="font-semibold mb-2 text-muted-foreground"
                style={{ fontSize: '0.78rem', textTransform: 'uppercase', letterSpacing: '0.04em' }}
              >
                Focus
              </div>
              <div className="flex flex-col gap-1">
                {FOCUS_OPTIONS.map(opt => (
                  <label
                    key={opt.value}
                    className={`flex items-start gap-2 p-2 rounded border ${focus === opt.value ? 'border-primary bg-white' : 'border-transparent'}`}
                    style={{ cursor: 'pointer' }}
                  >
                    <input
                      type="radio"
                      name="insight-focus"
                      className={cn(CHECK_BOX_CLASS, 'mt-1')}
                      checked={focus === opt.value}
                      onChange={() => setFocus(opt.value)}
                    />
                    <div>
                      <div className="font-semibold">{opt.label}</div>
                      <div className="text-muted-foreground" style={{ fontSize: '0.75rem' }}>
                        {opt.desc}
                      </div>
                    </div>
                  </label>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {error && (
        <Alert variant="danger" className="py-2 text-sm mb-4">
          {error}
        </Alert>
      )}

      {jobActive && job && (
        <div className="mb-4">
          <AiJobStatus
            job={job}
            doing="Generating insights"
            whenDone={
              insight
                ? 'The new insights replace these when they are ready.'
                : 'They show here when they are ready.'
            }
            onCancel={
              onCancelJob
                ? () => {
                    onCancelJob().catch(() => setError("Couldn't cancel it."));
                  }
                : undefined
            }
          />
        </div>
      )}

      {!insight && !generating && (
        <div className="text-center text-muted-foreground py-6">
          <LightbulbIcon
            className="text-3xl font-light block mb-2 text-muted-foreground"
            aria-hidden="true"
          />
          <p className="mb-1">No insights generated yet.</p>
          <small>
            Click <strong>Generate Insights</strong> to have the AI analyse this network's changes,
            node roles, and external events.
          </small>
        </div>
      )}

      {insight?.status === 'FAILED' && (
        <Alert variant="danger" className="text-sm">
          <strong>Generation failed:</strong> {insight.errorMessage ?? 'Unknown error'}
        </Alert>
      )}

      {insight?.status === 'COMPLETED' && (
        <div>
          {/* Summary */}
          {insight.summary && (
            <div className="p-4 rounded bg-muted mb-6 border-l border-primary border-[3px]">
              <p className="mb-0 text-sm">{insight.summary}</p>
            </div>
          )}

          {/* Narrative sections */}
          {insight.narrativeSections && insight.narrativeSections.length > 0 && (
            <div className="mb-6">
              {insight.narrativeSections.map((section, i) => (
                <div key={i} className="mb-4">
                  <h6 className="font-semibold mb-1">{section.title}</h6>
                  <p
                    className="text-sm text-muted-foreground mb-0"
                    style={{ whiteSpace: 'pre-wrap' }}
                  >
                    {section.content}
                  </p>
                </div>
              ))}
            </div>
          )}

          {/* Anomalies */}
          {insight.anomalies && insight.anomalies.length > 0 && (
            <div className="mb-6">
              <h6 className="border-b pb-1 mb-2">
                <OctagonAlertIcon className="mr-1" aria-hidden="true" />
                Anomalies
              </h6>
              {insight.anomalies.map((a, i) => (
                <div key={i} className="flex items-start gap-2 mb-2">
                  <Badge
                    variant={SEVERITY_VARIANT[a.severity] ?? 'secondary'}
                    className="shrink-0 mt-1"
                    style={{ fontSize: '0.65rem' }}
                  >
                    {a.severity}
                  </Badge>
                  <div>
                    <div className="text-sm font-semibold">{a.title}</div>
                    <div className="text-muted-foreground" style={{ fontSize: '0.8rem' }}>
                      {a.description}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          )}

          {/* Correlations */}
          {insight.correlations && insight.correlations.length > 0 && (
            <div className="mb-6">
              <h6 className="border-b pb-1 mb-2">
                <LinkIcon className="mr-1" aria-hidden="true" />
                Event Correlations
              </h6>
              <div className="border rounded overflow-hidden">
                <table className="data-table data-table-sm data-table-hover align-middle mb-0">
                  <thead className="bg-muted/50">
                    <tr>
                      <th className="text-muted-foreground font-normal">External Event</th>
                      <th className="text-muted-foreground font-normal">Network Change</th>
                      <th className="text-muted-foreground font-normal">Explanation</th>
                    </tr>
                  </thead>
                  <tbody>
                    {insight.correlations.map((c, i) => (
                      <tr key={i}>
                        <td className="text-sm">{c.externalEvent}</td>
                        <td className="text-sm">{c.networkChange}</td>
                        <td className="text-sm text-muted-foreground">{c.explanation}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Recommendations */}
          {insight.recommendations && insight.recommendations.length > 0 && (
            <div className="mb-6">
              <h6 className="border-b pb-1 mb-2">
                <SquareCheckIcon className="mr-1" aria-hidden="true" />
                Recommendations
              </h6>
              <ol className="pl-6 mb-0">
                {insight.recommendations.map((r, i) => (
                  <li key={i} className="text-sm mb-1">
                    {r}
                  </li>
                ))}
              </ol>
            </div>
          )}

          {/* How it was investigated (#626) */}
          {insight.agentSteps?.length || insight.agentHypotheses?.length ? (
            <div className="mb-6">
              <AgentInvestigationPanel
                about="network"
                hypotheses={insight.agentHypotheses ?? []}
                steps={insight.agentSteps ?? []}
                stopped={insight.agentStopped}
              />
            </div>
          ) : null}

          {/* Footer */}
          <div
            className="text-muted-foreground border-t pt-2 mt-2 flex flex-wrap gap-2 items-center"
            style={{ fontSize: '0.7rem' }}
          >
            <span>Generated {formatDateTime(insight.generatedAt)}</span>
            {insight.modelUsed && <span>· {insight.modelUsed}</span>}
            {insight.audience && (
              <span
                className={cn(
                  badgeVariants({ variant: 'default' }),
                  'bg-muted text-muted-foreground border'
                )}
                style={{ fontSize: '0.65rem', fontWeight: 400 }}
              >
                {AUDIENCE_LABELS[insight.audience] ?? insight.audience}
              </span>
            )}
            {insight.focus && (
              <span
                className={cn(
                  badgeVariants({ variant: 'default' }),
                  'bg-muted text-muted-foreground border'
                )}
                style={{ fontSize: '0.65rem', fontWeight: 400 }}
              >
                {FOCUS_LABELS[insight.focus] ?? insight.focus}
              </span>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
