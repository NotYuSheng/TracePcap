import { useState } from 'react';
import { Button } from '@govtechsg/sgds-react';
import { usePermission } from '@/features/me/useMe';
import { PermissionLock } from '@components/common/PermissionLock';
import { artifactsService } from './artifactsService';

/**
 * A captured password: masked, with a Reveal button for those allowed to (#1528). Each reveal is a
 * request of its own, which the server checks and writes to the audit log; Hide forgets it.
 */
export function SecretCell({
  fileId,
  credentialId,
  masked,
  username,
}: {
  fileId: string;
  credentialId: number;
  masked: string;
  username: string;
}) {
  const reveal = usePermission('REVEAL_CREDENTIALS');
  const [secret, setSecret] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const show = async () => {
    setBusy(true);
    setError(null);
    try {
      setSecret(await artifactsService.revealCredential(fileId, credentialId));
    } catch {
      setError('Could not reveal it.');
    } finally {
      setBusy(false);
    }
  };

  if (secret != null) {
    return (
      <span className="d-inline-flex align-items-center gap-2">
        <code className="artifact-secret" data-testid="revealed-secret">
          {secret === '' ? <em className="text-muted">(empty)</em> : secret}
        </code>
        <Button size="sm" variant="link" className="p-0" onClick={() => setSecret(null)}>
          Hide
        </Button>
      </span>
    );
  }
  return (
    <span className="d-inline-flex align-items-center gap-2 text-nowrap">
      <span className="font-monospace text-muted" aria-label="Password hidden">
        {masked}
      </span>
      {reveal.allowed ? (
        <Button
          size="sm"
          variant="outline-secondary"
          className="py-0 text-nowrap"
          disabled={busy}
          onClick={show}
          aria-label={`Reveal the password for ${username || 'this login'}`}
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
