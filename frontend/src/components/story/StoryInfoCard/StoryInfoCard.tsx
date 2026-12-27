import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import { Input } from '@/components/ui/input';
import { Textarea } from '@/components/ui/textarea';
import { ArrowDownIcon, ArrowRightIcon } from 'lucide-react';
import { Icon } from '@components/common/Icon';

const DEFAULT_MAX_FINDINGS = 20;
const DEFAULT_MAX_RISK_MATRIX = 15;

/** The four pipeline stages, 1–3 deterministic (ground truth), 4 the LLM narrating on top. */
const PIPELINE_STAGES = [
  {
    icon: 'bi-cpu',
    title: 'Deterministic analysis',
    sub: 'Suricata · nDPI · host & identity',
    llm: false,
  },
  {
    icon: 'bi-diagram-3',
    title: 'Knowledge board',
    sub: 'entities · relationships · findings',
    llm: false,
  },
  {
    icon: 'bi-clipboard2-check',
    title: 'Confirmed answers',
    sub: 'victim · C2 · malware · user',
    llm: false,
  },
  {
    icon: 'bi-robot',
    title: 'LLM: investigate & narrate',
    sub: 'names the answers, cannot override',
    llm: true,
  },
];

/** Dependency-free, theme-aware pipeline diagram: stages as boxes joined by arrows (stacks on mobile). */
function PipelineDiagram() {
  return (
    <div>
      <div className="flex flex-col md:flex-row items-stretch">
        {PIPELINE_STAGES.map((s, i) => (
          <div key={s.title} className="flex flex-col md:flex-row items-stretch flex-1">
            <div
              className={`border rounded p-2 flex-1 text-center ${s.llm ? 'border-info' : 'border-success'}`}
              style={{ minWidth: 0 }}
            >
              <Icon
                name={s.icon}
                aria-hidden="true"
                className={`${s.llm ? 'text-info' : 'text-success'}`}
              />
              <div className="font-semibold" style={{ fontSize: '0.78rem' }}>
                {s.title}
              </div>
              <div className="text-muted-foreground" style={{ fontSize: '0.68rem' }}>
                {s.sub}
              </div>
            </div>
            {i < PIPELINE_STAGES.length - 1 && (
              <div className="flex items-center justify-center text-muted-foreground px-1 py-1">
                <ArrowDownIcon aria-hidden="true" className="md:hidden" />
                <ArrowRightIcon aria-hidden="true" className="hidden md:inline" />
              </div>
            )}
          </div>
        ))}
      </div>
      <div className="text-muted-foreground mt-1" style={{ fontSize: '0.68rem' }}>
        <span className="text-success">■</span> deterministic ground truth &nbsp;·&nbsp;
        <span className="text-info">■</span> LLM narrates on top
      </div>
    </div>
  );
}

function CapControl({
  label,
  value,
  defaultValue,
  presets,
  total,
  onChange,
}: {
  label: string;
  value: number;
  defaultValue: number;
  presets: number[];
  total?: number;
  onChange: (n: number) => void;
}) {
  const [customInput, setCustomInput] = useState('');
  const applyCustom = () => {
    const n = parseInt(customInput, 10);
    if (!isNaN(n) && n > 0) onChange(n);
    setCustomInput('');
  };

  return (
    <div className="flex items-center gap-2 flex-wrap">
      <span className="text-muted-foreground text-sm font-semibold" style={{ minWidth: 140 }}>
        {label}:
      </span>
      {presets.map(p => (
        <Button
          key={p}
          type="button"
          size="sm"
          variant={value === p ? 'default' : 'outline'}
          style={{ minWidth: 44 }}
          onClick={() => onChange(p)}
        >
          {p}
        </Button>
      ))}
      <Button
        type="button"
        size="sm"
        variant={total !== undefined && value >= total ? 'default' : 'outline'}
        style={{ minWidth: 44 }}
        onClick={() => onChange(total ?? 999999)}
      >
        {total !== undefined ? `All ${total}` : 'All'}
      </Button>
      {value !== defaultValue &&
        !presets.includes(value) &&
        (total === undefined || value < total) && (
          <Button variant="secondary" type="button" size="sm" style={{ minWidth: 44 }}>
            {value}
          </Button>
        )}
      <div className="tp-input-group" style={{ width: 110 }}>
        <Input
          type="number"
          placeholder="Custom…"
          min={1}
          value={customInput}
          onChange={e => setCustomInput(e.target.value)}
          onKeyDown={e => e.key === 'Enter' && applyCustom()}
          onBlur={applyCustom}
          className="h-8 text-sm"
        />
      </div>
    </div>
  );
}

/** What the story is built from, what the LLM does and sees, and what on the page isn't the LLM's. */
export function StoryHowItWorks() {
  return (
    <div className="text-sm">
      <p className="text-muted-foreground mb-2">
        The story is built in stages. Deterministic analysis runs first and produces the ground
        truth; the LLM only investigates and narrates <em>on top of</em> those findings. It does not
        detect, and is told never to contradict them.
      </p>

      <PipelineDiagram />

      <h3 className="h6 mt-4 mb-1">What the LLM does</h3>
      <ol className="text-muted-foreground mb-2 pl-4">
        <li>
          <strong>Investigates.</strong> When the model can call tools, it forms two to four
          explanations from the findings and tests them with read-only lookups: hosts,
          conversations, who held an address, DNS lookups, IDS alerts, transferred files, findings,
          where traffic goes and traffic over time. Each result decides its next look. It stops when
          the explanations are settled or at the server&apos;s limits (by default 4 rounds and 10
          lookups, and 5 minutes checked between rounds). A model without tool calling runs one
          conversation search instead.
        </li>
        <li>
          <strong>Writes.</strong> From everything below, plus the explanations it tested and a
          one-line summary of each lookup: the verdict in one sentence, the parts of the story (each
          with its point in one sentence, up to three numbers it rests on, and how serious it is),
          the events with their times, and three questions to ask next. It gives an event no time
          rather than guess one.
        </li>
      </ol>

      <h3 className="h6 mt-4 mb-1">What is sent to the LLM</h3>
      <ul className="text-muted-foreground mb-2 pl-4">
        <li>
          <strong>Confirmed answers</strong>: the deterministic answers to the standard questions
          (such as victim, C2, malware, signed-in user, downloads and lateral movement) with their
          grades, as ground truth it must name and must not contradict; the alternatives the checks
          ruled out; analyst annotations.
        </li>
        <li>
          File details, a traffic summary, the protocol and category breakdowns, and packets over
          time.
        </li>
        <li>
          <strong>Deterministic findings</strong>: from 8 detectors (nDPI risks, beacons, TLS
          anomalies, volume, fan-out, long sessions, unknown applications, port mismatches), the
          most serious first, up to the limit set under Regenerate.
        </li>
        <li>
          <strong>Full-capture aggregates</strong>: outside networks, the protocol risk matrix, TLS
          counts, beacon candidates.
        </li>
        <li>
          <strong>What its lookups return</strong>, to the investigating step: host names, devices
          and MACs; conversations, with the TLS server name (SNI) where there is one; DNS names
          looked up and their answers; IDS alert signatures, with a sample HTTP request (method,
          host, URL) where there was one; transferred files by name, URL, type and hash. The writing
          step gets a one-line summary of each.
        </li>
        <li>Anything you add as additional context under Regenerate.</li>
      </ul>
      <p className="text-muted-foreground mb-1">
        <strong>Never sent:</strong> packet payloads, HTTP bodies, or the contents of transferred
        files.
      </p>

      <h3 className="h6 mt-4 mb-1">What on the page isn&apos;t the LLM&apos;s</h3>
      <p className="text-muted-foreground mb-0">
        The counts of checks under the headline and in <em>What&apos;s open</em>, the traffic strip
        and its chart,
        <em> Traffic make-up</em> and <em>Every finding</em> are computed, not written. The findings
        under each part are placed by matching each finding to the part&apos;s text (its type, an
        nDPI risk&apos;s name, a port), among the parts that name one of its hosts; the LLM writes
        that text but doesn&apos;t choose the findings. A finding no part talks about stays in{' '}
        <em>Every finding</em>.
      </p>
    </div>
  );
}

interface StoryPromptSettingsProps {
  additionalContext?: string;
  onAdditionalContextChange?: (value: string) => void;
  maxFindings?: number;
  onMaxFindingsChange?: (value: number) => void;
  totalFindings?: number;
  maxRiskMatrix?: number;
  onMaxRiskMatrixChange?: (value: number) => void;
  totalRiskMatrix?: number;
}

/** What the analyst can tell the LLM and how much evidence goes into the prompt. */
export function StoryPromptSettings({
  additionalContext,
  onAdditionalContextChange,
  maxFindings = DEFAULT_MAX_FINDINGS,
  onMaxFindingsChange,
  totalFindings,
  maxRiskMatrix = DEFAULT_MAX_RISK_MATRIX,
  onMaxRiskMatrixChange,
  totalRiskMatrix,
}: StoryPromptSettingsProps) {
  return (
    <div className="story-prompt-settings">
      {onAdditionalContextChange !== undefined && (
        <div className="mt-4">
          <Label className="text-sm font-semibold mb-1">
            Additional context <span className="text-muted-foreground font-normal">(optional)</span>
          </Label>
          <Textarea
            rows={3}
            placeholder={
              'Help the LLM produce a more relevant story by providing context it cannot see, e.g.:\n' +
              '• Known actors or devices involved\n' +
              '• Suspected incident type (e.g. data exfiltration, C2, lateral movement)\n' +
              '• Purpose of the capture session or environment details\n' +
              '• Specific IPs, ports, or time ranges to focus on'
            }
            value={additionalContext}
            onChange={e => onAdditionalContextChange(e.target.value)}
          />
        </div>
      )}
      {(onMaxFindingsChange || onMaxRiskMatrixChange) && (
        <details className="mt-4 story-advanced">
          <summary className="text-sm text-muted-foreground">Advanced: prompt limits</summary>
          <div className="mt-2">
            <Label className="text-sm font-semibold mb-2">
              Prompt limits{' '}
              <span className="text-muted-foreground font-normal">
                (reduce if generation fails due to context length)
              </span>
            </Label>
            <div className="flex flex-col gap-2">
              {onMaxFindingsChange && (
                <CapControl
                  label="Max findings"
                  value={maxFindings}
                  defaultValue={DEFAULT_MAX_FINDINGS}
                  presets={[5, 10, 20, 50]}
                  total={totalFindings}
                  onChange={onMaxFindingsChange}
                />
              )}
              {onMaxRiskMatrixChange && (
                <CapControl
                  label="Max risk matrix rows"
                  value={maxRiskMatrix}
                  defaultValue={DEFAULT_MAX_RISK_MATRIX}
                  presets={[5, 10, 15, 30]}
                  total={totalRiskMatrix}
                  onChange={onMaxRiskMatrixChange}
                />
              )}
            </div>
          </div>
        </details>
      )}
    </div>
  );
}
