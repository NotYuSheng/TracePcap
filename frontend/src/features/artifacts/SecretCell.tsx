import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { usePermission } from '@/features/me/useMe';
import { PermissionLock } from '@components/common/PermissionLock';
import { artifactsService } from './artifactsService';
import { EyeIcon } from 'lucide-react';

/**
 * A captured password: masked, with a Reveal button for those allowed to (#1528). Each reveal is a
 * request of its own, which the server checks and writes to the audit log; Hide forgets it.
 */
export function SecretCell({
  fileId,
  credentialId,
  masked,
  username,
  kind,
}: {
  fileId: string;
  credentialId: number;
  masked: string;
  username: string;
  /** "password" or "hash": only the button wording changes. */
  kind?: string;
}) {
  const reveal = usePermission('REVEAL_CREDENTIALS');
  const noun = kind === 'hash' ? 'hash' : 'password';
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
      <span className="inline-flex items-center gap-2">
        <code className="artifact-secret artifact-secret-wrap" data-testid="revealed-secret">
          {secret === '' ? <em className="text-muted-foreground">(empty)</em> : secret}
        </code>
        <Button variant="link" size="sm" className="p-0" onClick={() => setSecret(null)}>
          Hide
        </Button>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-2 whitespace-nowrap">
      <span className="font-mono text-muted-foreground" aria-label="Password hidden">
        {masked}
      </span>
      {reveal.allowed ? (
        <Button
          variant="outline"
          size="sm"
          className="py-0 whitespace-nowrap"
          disabled={busy}
          onClick={show}
          aria-label={`Reveal the ${noun} for ${username || 'this login'}`}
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
