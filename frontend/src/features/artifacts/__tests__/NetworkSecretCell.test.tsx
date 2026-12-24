import { fireEvent, render, screen } from '@testing-library/react';
import { http, HttpResponse } from 'msw';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { server } from '@/test/msw';
import { NetworkSecretCell } from '../NetworkSecretCell';

const permission = { allowed: true, reason: null as string | null };
vi.mock('@/features/me/useMe', () => ({
  usePermission: () => ({ ...permission, permission: null }),
  useMe: () => null,
  asSentence: (s: string) => s,
}));

const login = { protocol: 'FTP', serverIp: '10.0.0.21', serverPort: 21, username: 'ben', secretKind: 'password' };
const snap = (order: number, day: string) => ({
  snapshotId: `s${order}`,
  order,
  fileId: `f${order}`,
  fileName: `week${order + 1}.pcap`,
  capturedAt: `2026-01-${day}T09:00:00Z`,
});

describe('NetworkSecretCell (#1536)', () => {
  beforeEach(() => {
    permission.allowed = true;
  });

  it('masks the password, says it changed, and Reveal lists each with its capture', async () => {
    let body: unknown = null;
    server.use(
      http.post('*/monitor/networks/n1/artifacts/credentials/reveal', async ({ request }) => {
        body = await request.json();
        return HttpResponse.json({
          secrets: [
            { snapshot: snap(0, '05'), secret: 'summer24', outcome: 'ACCEPTED', sent: 2 },
            { snapshot: snap(1, '12'), secret: 'winter25', outcome: 'ACCEPTED', sent: 1 },
          ],
        });
      })
    );
    render(<NetworkSecretCell networkId="n1" login={login} distinct={2} />);
    expect(screen.getByLabelText('Password hidden')).toHaveTextContent('••••••••');
    expect(screen.getByText('2 different')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Reveal the passwords for ben' }));
    const shown = await screen.findByTestId('revealed-secrets');
    expect(shown).toHaveTextContent('summer24');
    expect(shown).toHaveTextContent('winter25');
    expect(body).toEqual(login);

    fireEvent.click(screen.getByRole('button', { name: 'Hide' }));
    expect(screen.queryByTestId('revealed-secrets')).toBeNull();
  });

  it('shows the lock, not a Reveal, without the permission', () => {
    permission.allowed = false;
    render(<NetworkSecretCell networkId="n1" login={login} distinct={1} />);
    expect(screen.queryByRole('button', { name: /Reveal/ })).toBeNull();
    expect(screen.queryByText(/different/)).toBeNull();
  });
});
