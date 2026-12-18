/**
 * The server's explanation when a save was made from a stale copy (#444): someone else saved the
 * same thing since it was loaded. Null for any other error, so callers fall back to their own.
 */
export function staleEditMessage(err: unknown): string | null {
  const res = (
    err as { response?: { status?: number; data?: { errorCode?: string; message?: string } } }
  )?.response;
  if (res?.status !== 409 || res.data?.errorCode !== 'STALE_EDIT') return null;
  return (
    res.data.message ??
    'Someone else changed this since you opened it. Reload, then make your change again.'
  );
}
