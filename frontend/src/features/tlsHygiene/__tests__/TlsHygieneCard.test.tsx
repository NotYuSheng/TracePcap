import { render, screen, within } from '@testing-library/react';
import { http, HttpResponse } from 'msw';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { server } from '@/test/msw';
import { TlsHygieneCard } from '../TlsHygieneCard';

const renderCard = () =>
  render(
    <MemoryRouter>
      <TlsHygieneCard fileId="f1" />
    </MemoryRouter>
  );

describe('TlsHygieneCard (#1486)', () => {
  it('lists each server with its problems and links to its conversations', async () => {
    server.use(
      http.get('*/files/f1/tls-findings', () =>
        HttpResponse.json({
          tlsConversations: 40,
          servers: [
            {
              server: '203.0.113.9', port: 443, serverName: 'bank.example', conversations: 3,
              problems: [{ kind: 'SELF_SIGNED', detail: 'issued by itself' }, { kind: 'OLD_PROTOCOL', detail: 'TLS 1.0' }],
              labels: ['Self-signed certificate', 'Old protocol version'],
            },
          ],
        })
      )
    );
    renderCard();
    const card = await screen.findByTestId('tls-hygiene-card');
    expect(within(card).getByText(/1 server with problems, in 40 TLS conversations/)).toBeInTheDocument();
    expect(within(card).getByText('Self-signed certificate: issued by itself')).toBeInTheDocument();
    expect(within(card).getByText('Old protocol version: TLS 1.0')).toBeInTheDocument();
    expect(within(card).getByRole('link', { name: '3 conversations' })).toHaveAttribute(
      'href', '/analysis/f1/conversations?dstIp=203.0.113.9&port=443');
  });

  it('says there are none when the TLS is clean', async () => {
    server.use(http.get('*/files/f1/tls-findings', () => HttpResponse.json({ tlsConversations: 12, servers: [] })));
    renderCard();
    expect(await screen.findByText(/No certificate or protocol problems in 12 TLS conversations/)).toBeInTheDocument();
  });

  it('is hidden when the capture has no TLS', async () => {
    let asked = false;
    server.use(http.get('*/files/f1/tls-findings', () => { asked = true; return HttpResponse.json({ tlsConversations: 0, servers: [] }); }));
    renderCard();
    await new Promise(r => setTimeout(r, 50));
    expect(asked).toBe(true);
    expect(screen.queryByTestId('tls-hygiene-card')).toBeNull();
  });
});
