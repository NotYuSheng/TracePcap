import { fireEvent, render, screen } from '@testing-library/react';
import { http, HttpResponse } from 'msw';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { server } from '@/test/msw';
import { SecretCell } from '../SecretCell';

const permission = { allowed: true, reason: null as string | null };
vi.mock('@/features/me/useMe', () => ({
  usePermission: () => ({ ...permission, permission: null }),
  useMe: () => null,
  asSentence: (s: string) => s,
}));

const renderCell = () =>
  render(<SecretCell fileId="f1" credentialId={7} masked="••••••••" username="ftpuser" />);

describe('SecretCell (#1528)', () => {
  beforeEach(() => {
    permission.allowed = true;
    permission.reason = null;
  });

  it('shows the mask, and the password only after Reveal; Hide forgets it', async () => {
    let asked = 0;
    server.use(
      http.post('*/files/f1/artifacts/credentials/7/reveal', () => {
        asked++;
        return HttpResponse.json({ secret: 's3cret!' });
      })
    );
    renderCell();
    expect(screen.getByLabelText('Password hidden')).toHaveTextContent('••••••••');
    expect(asked).toBe(0);

    fireEvent.click(screen.getByRole('button', { name: 'Reveal the password for ftpuser' }));
    expect(await screen.findByTestId('revealed-secret')).toHaveTextContent('s3cret!');
    expect(asked).toBe(1);

    fireEvent.click(screen.getByRole('button', { name: 'Hide' }));
    expect(screen.queryByTestId('revealed-secret')).toBeNull();
    expect(screen.getByLabelText('Password hidden')).toBeInTheDocument();
  });

  it('says so when the reveal fails', async () => {
    server.use(http.post('*/files/f1/artifacts/credentials/7/reveal', () => new HttpResponse(null, { status: 403 })));
    renderCell();
    fireEvent.click(screen.getByRole('button', { name: /Reveal the password/ }));
    expect(await screen.findByText('Could not reveal it.')).toBeInTheDocument();
    expect(screen.queryByTestId('revealed-secret')).toBeNull();
  });

  it('offers no Reveal to a role without the permission', () => {
    permission.allowed = false;
    permission.reason = "your role (Viewer) doesn't include it";
    renderCell();
    expect(screen.queryByRole('button', { name: /Reveal the password/ })).toBeNull();
    expect(screen.getByLabelText('Password hidden')).toBeInTheDocument();
    expect(screen.getByTestId('permission-lock-REVEAL_CREDENTIALS')).toBeInTheDocument();
  });
});
