import { useState } from 'react';
import { Button } from '@govtechsg/sgds-react';
import { usePermission } from '@/features/me/useMe';
import { PermissionLock } from '@components/common/PermissionLock';
import { formatDate, formatNumber } from '@/utils/formatters';
import { OutcomeBadge } from './ArtifactCells';
import {
  networkArtifactsService,
  type RevealLoginRequest,
  type RevealedSecretInCapture,
} from './networkArtifactsService';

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
        className="d-inline-flex flex-column gap-1"
        style={{ minWidth: '16rem' }}
        data-testid="revealed-secrets"
      >
        {secrets.map((s, i) => (
          <span key={i} className="d-flex flex-wrap align-items-center gap-2 small">
            <code className="artifact-secret artifact-secret-wrap">
              {s.secret === '' ? <em className="text-muted">(empty)</em> : s.secret}
            </code>
            <span className="text-muted text-nowrap">
              {s.snapshot?.capturedAt ? formatDate(s.snapshot.capturedAt) : s.snapshot?.fileName}
            </span>
            <OutcomeBadge outcome={s.outcome} />
          </span>
        ))}
        <Button
          size="sm"
          variant="link"
          className="p-0 align-self-start"
          onClick={() => setSecrets(null)}
        >
          Hide
        </Button>
      </span>
    );
  }
  return (
    <span className="d-inline-flex align-items-center gap-2 text-nowrap">
      <span
        className="font-monospace text-muted"
        aria-label={noun === 'hash' ? 'Hash hidden' : 'Password hidden'}
      >
        {MASK}
      </span>
      {distinct > 1 && <span className="small text-muted">{formatNumber(distinct)} different</span>}
      {reveal.allowed ? (
        <Button
          size="sm"
          variant="outline-secondary"
          className="py-0 text-nowrap"
          disabled={busy}
          onClick={show}
          aria-label={`Reveal the ${noun}s for ${login.username || 'this login'}`}
        >
          <i className="bi bi-eye me-1" aria-hidden="true" />
          Reveal
        </Button>
      ) : (
        <PermissionLock action="REVEAL_CREDENTIALS" />
      )}
      {error && <span className="small text-danger">{error}</span>}
    </span>
  );
}
