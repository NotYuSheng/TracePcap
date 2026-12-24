import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { usePermission } from '@/features/me/useMe';
import { PermissionLock } from '@components/common/PermissionLock';
import { formatDate, formatNumber } from '@/utils/formatters';
import { OutcomeBadge } from './ArtifactCells';
import {
  networkArtifactsService,
  type RevealLoginRequest,
  type RevealedSecretInCapture,
} from './networkArtifactsService';
import { EyeIcon } from 'lucide-react';

const MASK = '••••••••';

/**
 * A login's secrets across a monitored network's captures (#1536): masked, with how many different
 * ones were sent, and a Reveal for those allowed to. Revealing lists each secret with the capture
 * it was sent in and how it fared there; the server audits every credential it reads.
 */
export function NetworkSecretCell({
  networkId,
  login,
  distinct,
  kind,
}: {
  networkId: string;
  login: RevealLoginRequest;
  /** How many different secrets the login sent. */
  distinct: number;
  /** "password" or "hash": only the wording changes. */
  kind?: string;
}) {
  const reveal = usePermission('REVEAL_CREDENTIALS');
  const noun = kind === 'hash' ? 'hash' : 'password';
  const [secrets, setSecrets] = useState<RevealedSecretInCapture[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const show = async () => {
    setBusy(true);
    setError(null);
    try {
      setSecrets(await networkArtifactsService.reveal(networkId, login));
    } catch {
      setError('Could not reveal it.');
    } finally {
      setBusy(false);
    }
  };

  if (secrets != null) {
    return (
      <span
        className="inline-flex flex-col gap-1"
        style={{ minWidth: '16rem' }}
        data-testid="revealed-secrets"
      >
        {secrets.map((s, i) => (
          <span key={i} className="flex flex-wrap items-center gap-2 text-sm">
            <code className="artifact-secret artifact-secret-wrap">
              {s.secret === '' ? <em className="text-muted-foreground">(empty)</em> : s.secret}
            </code>
            <span className="text-muted-foreground whitespace-nowrap">
              {s.snapshot?.capturedAt ? formatDate(s.snapshot.capturedAt) : s.snapshot?.fileName}
            </span>
            <OutcomeBadge outcome={s.outcome} />
          </span>
        ))}
        <Button
          variant="link"
          size="sm"
          className="p-0 self-start"
          onClick={() => setSecrets(null)}
        >
          Hide
        </Button>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap">
      <span
        className="font-mono text-muted-foreground"
        aria-label={noun === 'hash' ? 'Hash hidden' : 'Password hidden'}
      >
        {MASK}
      </span>
      {distinct > 1 && (
        <span className="text-sm text-muted-foreground">{formatNumber(distinct)} different</span>
      )}
      {reveal.allowed ? (
        <Button
          variant="outline"
          size="sm"
          className="py-0 whitespace-nowrap"
          disabled={busy}
          onClick={show}
          aria-label={`Reveal the ${noun}s for ${login.username || 'this login'}`}
        >
          <EyeIcon aria-hidden="true" className="mr-1" />
          Reveal
        </Button>
      ) : (
        <PermissionLock action="REVEAL_CREDENTIALS" />
      )}
      {error && <span className="text-sm text-destructive">{error}</span>}
    </span>
  );
}
