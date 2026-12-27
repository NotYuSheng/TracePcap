import { SideDrawer } from '@components/common/SideDrawer';
import { useState } from 'react';
import { Button } from '@/components/ui/button';
import type { HoneypotHost, Honeypots } from '@/types';
import { AdjudicationPanel } from '@components/common/AdjudicationPanel/AdjudicationPanel';
import {
  honeypotGrade,
  honeypotLines,
  honeypotText,
  isHoneypot,
} from '@/features/insights/honeypots';
import { Icon } from '@components/common/Icon';

interface Props {
  fileId: string;
  honeypots: Honeypots;
  /** Called after an override or evidence change, so the parent re-reads the report. */
  onChanged: () => void;
}

const STRENGTH_LABEL: Record<string, string> = { STRONG: 'strong', MEDIUM: 'medium', WEAK: 'weak' };

/**
 * The hosts that read as honeypots, one line each (docs/architecture/investigation-framework.rst,
 * "Honeypots"). A decoy changes how the rest reads: what reaches it is the attack, and what it
 * downloads is the catch. "Why · change" opens its signals, an override and analyst evidence.
 */
export function HoneypotLine({ fileId, honeypots, onChanged }: Props) {
  const [open, setOpen] = useState<string | null>(null);
  const lines = honeypotLines(honeypots.hosts);
  if (lines.length === 0) return null;
  const shown = honeypots.hosts.find(h => h.host === open) ?? null;
  return (
    <>
      {lines.map(h => (
        <div
          key={h.host}
          className="story-summary-context"
          data-testid={`story-honeypot-${h.host}`}
        >
          <Icon
            name={isHoneypot(h) ? 'bi-bug' : h.label ? 'bi-check-circle' : 'bi-question-circle'}
            aria-hidden="true"
          />
          <span>
            <b>{honeypotText(h)}</b>
            <span className="story-summary-meta"> · {honeypotGrade(h)}</span>
          </span>
          <Button variant="link" size="sm" className="p-0 ml-auto" onClick={() => setOpen(h.host)}>
            Why · change
          </Button>
        </div>
      ))}
      <SideDrawer
        show={!!shown}
        onHide={() => setOpen(null)}
        title={<>Is {shown?.host} a honeypot?</>}
        titleId="honeypot-host-title"
        wide
      >
        {shown && (
          <HoneypotHostBody
            fileId={fileId}
            honeypots={honeypots}
            host={shown}
            onChanged={onChanged}
          />
        )}
      </SideDrawer>
    </>
  );
}

/**
 * One host's honeypot role: what the signals say, an override, analyst evidence and the signals
 * themselves. In the Story line's drawer and in the host details drawer.
 */
export function HoneypotHostBody({
  fileId,
  honeypots,
  host,
  onChanged,
  compact = false,
}: Props & {
  host: HoneypotHost;
  /** In the host drawer, beside the identity: the verdict first, one line of explanation. */
  compact?: boolean;
}) {
  const panel = (
    <AdjudicationPanel
      fileId={fileId}
      question={honeypots.question}
      entityKey={host.host}
      title="Honeypot"
      verdict={{
        label: host.label
          ? host.honeypot && isHoneypot(host) && host.label === 'Honeypot'
            ? `Honeypot (${host.honeypot})`
            : host.label
          : 'Not settled',
        basis: host.basis,
        confidence: host.label ? host.confidence : undefined,
        contested: host.contested,
        candidates: host.candidates.map(c => ({
          label: c.label,
          source: 'signals',
          score: c.score,
          reasons: c.reasons,
        })),
      }}
      labelOptions={honeypots.options}
      onChanged={onChanged}
    />
  );
  const undetermined = !host.label && host.reason && (
    <p className="text-sm" data-testid="honeypot-undetermined">
      <b>Not settled:</b> {host.reason}.
    </p>
  );
  // In the host drawer the panel's own "Honeypot" heading leads, with one line of explanation; in
  // the Story drawer, titled "Is … a honeypot?", the explainer comes first.
  return (
    <>
      {compact ? (
        <>
          {panel}
          <p className="text-sm text-muted-foreground mb-2">
            For the whole address, every device that used it. TracePcap needs two signals, one a
            match in its signature file. If you know it&apos;s a decoy, or that it isn&apos;t, say
            so: your answer replaces the inference.
          </p>
          {undetermined}
        </>
      ) : (
        <>
          <p className="text-sm text-muted-foreground">
            A stock honeypot gives itself away: a default banner, a default certificate, a Windows
            SMB server on a Linux stack. One signal is never enough, since a real server can send
            the same banner: TracePcap needs two, one of them a match in its signature file
            {honeypots.signaturesVersion ? ` (version ${honeypots.signaturesVersion})` : ''}. If you
            know better, say so: your answer replaces the inference, and evidence you add counts
            toward it.
          </p>
          {undetermined}
          {panel}
        </>
      )}
      <h6 className="border-b pb-1 mb-2">Signals</h6>
      {host.signals.length === 0 ? (
        <p className="text-sm text-muted-foreground mb-0">
          {host.label
            ? 'None: only an analyst\u2019s word.'
            : 'None: nothing it sent or did points at a honeypot.'}
        </p>
      ) : (
        <ul className="text-sm mb-0" data-testid="honeypot-signals">
          {host.signals.map(s => (
            <li key={`${s.source}-${s.id}-${s.text}`}>
              <span className="story-summary-meta">
                {s.source === 'signature'
                  ? 'Signature'
                  : s.source === 'behaviour'
                    ? 'Behaviour'
                    : 'Analyst'}
                {s.strength ? `, ${STRENGTH_LABEL[s.strength] ?? s.strength.toLowerCase()}` : ''}
                {' · '}
              </span>
              {s.text}
            </li>
          ))}
        </ul>
      )}
    </>
  );
}
