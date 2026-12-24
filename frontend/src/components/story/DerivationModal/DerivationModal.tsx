import { SideDrawer } from '@components/common/SideDrawer';
import { Link } from 'react-router-dom';
import type { Answer } from '@/types';
import { ArrowRightIcon, CornerDownRightIcon } from 'lucide-react';

/** Grade → chip colour and wording, as on the answer itself. */
const GRADE: Record<string, { bg: string; label: string }> = {
  MEASURED: { bg: '#198754', label: 'Measured' },
  REPORTED: { bg: '#b35900', label: 'Reported' },
  INFERRED: { bg: '#6c757d', label: 'Inferred' },
};

/** At most this many conversation links per step; the rest are counted. */
const LINKS_SHOWN = 3;

interface DerivationModalProps {
  answer: Answer;
  label: string;
  show: boolean;
  onHide: () => void;
  /** The capture, so a step can link to its conversations; links are left out without it. */
  fileId?: string;
}

/**
 * How a deterministic answer was reached, step by step (#1293): what each check found, the rule
 * that took it to the next claim, how directly each is known, and the conversations it rests on.
 * The steps come from the checks themselves, so they are what the code did, not a summary of it.
 */
export function DerivationModal({ answer, label, show, onHide, fileId }: DerivationModalProps) {
  const steps = answer.derivation ?? [];
  return (
    <SideDrawer
      show={show}
      onHide={onHide}
      title={<>How we got here: {label}</>}
      titleId="derivation-title"
      wide
    >
      <p className="text-muted-foreground text-sm">
        Deterministic checks over the capture, no LLM. Each step is what was found, and the rule
        that took it to the next claim; steps without a rule are context.
      </p>
      <ol className="pl-4 mb-4">
        {steps.map((s, i) => {
          const g = GRADE[s.grade] ?? { bg: '#6c757d', label: s.grade };
          const links = fileId ? s.conversations.slice(0, LINKS_SHOWN) : [];
          const more = fileId ? s.conversations.length - links.length : 0;
          return (
            <li key={i} className="mb-4" data-testid="derivation-step">
              <div className="flex items-start gap-2">
                <span style={{ overflowWrap: 'anywhere' }}>{s.found}</span>
                <span
                  className="shrink-0"
                  style={{
                    fontSize: 9,
                    fontWeight: 600,
                    color: '#fff',
                    background: g.bg,
                    borderRadius: 3,
                    padding: '1px 5px',
                    marginTop: 3,
                  }}
                >
                  {g.label}
                </span>
              </div>
              {s.rule && (
                <div className="text-muted-foreground text-sm mt-1">
                  <CornerDownRightIcon aria-hidden="true" className="mr-1" />
                  <strong>Rule:</strong> {s.rule}
                </div>
              )}
              {links.length > 0 && (
                <div className="text-sm mt-1 flex flex-wrap gap-2">
                  {links.map((id, j) => (
                    <Link
                      key={`${id}-${j}`}
                      to={`/analysis/${fileId}/conversations?highlight=${encodeURIComponent(id)}`}
                      onClick={onHide}
                    >
                      Conversation {j + 1}{' '}
                      <ArrowRightIcon aria-hidden="true" />
                    </Link>
                  ))}
                  {more > 0 && <span className="text-muted-foreground">and {more} more</span>}
                </div>
              )}
            </li>
          );
        })}
      </ol>
      <div className="border-t pt-2 text-sm">
        <strong>Answer:</strong> {answer.headline}
      </div>
    </SideDrawer>
  );
}
