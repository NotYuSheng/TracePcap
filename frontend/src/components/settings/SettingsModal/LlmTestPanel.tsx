import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Spinner } from '@components/common/Spinner/Spinner';
import { settingsService, type LlmTestResult } from '@/features/settings';
import {
  CircleCheckIcon,
  CircleMinusIcon,
  CircleXIcon,
  PlugIcon,
  TriangleAlertIcon,
  type LucideIcon,
} from 'lucide-react';

function apiMessage(err: unknown): string | null {
  return (err as { response?: { data?: { message?: string } } })?.response?.data?.message ?? null;
}

/** A check's result as its icon, in its colour. */
function StatusIcon({ status }: { status: string }) {
  const { icon: Glyph, tone } = ICON[status] ?? ICON.SKIPPED;
  return <Glyph className={tone} aria-hidden="true" />;
}

const ICON: Record<string, { icon: LucideIcon; tone: string }> = {
  OK: { icon: CircleCheckIcon, tone: 'text-success' },
  WARN: { icon: TriangleAlertIcon, tone: 'text-warning' },
  FAIL: { icon: CircleXIcon, tone: 'text-destructive' },
  SKIPPED: { icon: CircleMinusIcon, tone: 'text-muted-foreground' },
};

/**
 * Tests the LLM connection: reach the server, key accepted, model available, model replies. Blank
 * candidate fields use the current settings. When the server lists its models, they can be picked.
 */
export function LlmTestPanel({
  candidate,
  onPickModel,
  label = 'Test connection',
}: {
  /** Values to test before saving; omitted fields use the current settings. */
  candidate?: { baseUrl?: string; apiKey?: string; model?: string };
  /** Offered when the server lists models; null hides the picker. */
  onPickModel?: ((model: string) => void) | null;
  label?: string;
}) {
  const [running, setRunning] = useState(false);
  const [result, setResult] = useState<LlmTestResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const run = async () => {
    setRunning(true);
    setError(null);
    try {
      setResult(await settingsService.testLlm(candidate ?? {}));
    } catch (err) {
      setResult(null);
      setError(apiMessage(err) ?? "Couldn't run the test.");
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="llm-test">
      <Button variant="outline" size="sm" onClick={run} disabled={running}>
        {running ? (
          <>
            <Spinner animation="border" size="sm" className="mr-2" />
            Testing…
          </>
        ) : (
          <>
            <PlugIcon aria-hidden="true" className="mr-1" />
            {label}
          </>
        )}
      </Button>
      {error && <p className="text-sm text-destructive mt-2 mb-0">{error}</p>}
      {result && (
        <div className="mt-2" role="status" aria-live="polite">
          <p
            className={`text-sm font-semibold mb-1 ${
              !result.ok
                ? 'text-destructive'
                : result.steps.some(s => s.status === 'WARN')
                  ? 'text-amber-700 dark:text-amber-300'
                  : 'text-success'
            }`}
          >
            {!result.ok
              ? 'Not working.'
              : result.steps.some(s => s.status === 'WARN')
                ? 'Connected, with a warning.'
                : 'Connected.'}{' '}
            <span className="font-normal text-muted-foreground">
              {result.model} at <span className="font-mono">{result.baseUrl}</span>
            </span>
          </p>
          <ul className="list-none pl-0 text-sm mb-2">
            {result.steps.map(s => (
              <li key={s.key} className="flex gap-2 items-baseline">
                <StatusIcon status={s.status} />
                <span>
                  <b>{s.label}</b>
                  <span className="sr-only"> {s.status.toLowerCase()}</span>: {s.detail}
                </span>
              </li>
            ))}
          </ul>
          {onPickModel && result.models.length > 0 && (
            <div className="text-sm">
              <span className="text-muted-foreground mr-1">The server's models:</span>
              {result.models.map(m => (
                <Button
                  key={m}
                  size="sm"
                  variant={m === result.model ? 'default' : 'outline'}
                  className="mr-1 mb-1 py-0"
                  onClick={() => onPickModel(m)}
                  disabled={m === result.model}
                >
                  {m}
                </Button>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
