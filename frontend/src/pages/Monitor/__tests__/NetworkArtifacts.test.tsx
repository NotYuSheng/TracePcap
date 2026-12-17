import { render, screen, waitFor, fireEvent, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { http, HttpResponse } from 'msw';
import { beforeAll, describe, expect, it } from 'vitest';
import { server } from '@/test/msw';
import { NetworkArtifacts } from '../components/NetworkArtifacts';

// ScrollableTable observes its table with ResizeObserver, which jsdom doesn't define.
beforeAll(() => {
  globalThis.ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
});

const snap = (order: number, day: string) => ({
  snapshotId: `s${order}`,
  order,
  fileId: `f${order}`,
  fileName: `week${order + 1}.pcap`,
  capturedAt: `2026-01-${day}T09:00:00Z`,
});

const row = (name: string, first: number, last: number, seenIn: number) => ({
  website: {
    name,
    conversations: 2,
    clientCount: 1,
    serverCount: 1,
    bytes: 10,
    clients: ['10.0.0.5'],
    servers: ['10.0.0.1'],
    apps: [],
    encrypted: false,
  },
  seen: {
    first: snap(first, `0${first + 1}`),
    last: snap(last, `0${last + 1}`),
    seenIn,
    snapshotCount: 3,
    newInLatest: first === 2,
  },
});

describe('NetworkArtifacts', () => {
  it('shows where each website was seen, and the switch keeps only what is new in the latest capture', async () => {
    const asked: string[] = [];
    server.use(
      http.get('*/monitor/networks/n1/artifacts', () =>
        HttpResponse.json({
          snapshots: 3,
          latest: snap(2, '03'),
          websites: 2,
          newWebsites: 1,
          certificates: 0,
          newCertificates: 0,
          userAgents: 0,
          newUserAgents: 0,
          dnsNames: 0,
          newDnsNames: 0,
        })
      ),
      http.get('*/monitor/networks/n1/artifacts/websites', ({ request }) => {
        const newOnly = new URL(request.url).searchParams.get('newOnly') === 'true';
        asked.push(newOnly ? 'new' : 'all');
        const data = newOnly
          ? [row('new.example', 2, 2, 1)]
          : [row('new.example', 2, 2, 1), row('old.example', 0, 2, 3)];
        return HttpResponse.json({
          data,
          page: 1,
          pageSize: 50,
          total: data.length,
          totalPages: 1,
        });
      })
    );

    render(
      <MemoryRouter>
        <NetworkArtifacts networkId="n1" snapshotCount={3} />
      </MemoryRouter>
    );

    expect(await screen.findByText('old.example')).toBeInTheDocument();
    expect(screen.getByText('3 of 3 captures')).toBeInTheDocument();
    // One "New" badge on the new row; the section's nav shows +1 new.
    expect(screen.getAllByText('New')).toHaveLength(1);
    expect(screen.getByLabelText('1 new')).toBeInTheDocument();
    // An address opens the latest capture it was seen in.
    expect(screen.getAllByRole('link', { name: '10.0.0.5' })[0]).toHaveAttribute(
      'href',
      '/analysis/f2/conversations?ip=10.0.0.5'
    );

    fireEvent.click(screen.getByLabelText('New in the latest capture'));
    await waitFor(() => expect(screen.queryByText('old.example')).not.toBeInTheDocument());
    expect(screen.getByText('new.example')).toBeInTheDocument();
    expect(asked).toEqual(['all', 'new']);
  });

  it('lists DNS lookups across the captures, an unanswered new name marked', async () => {
    server.use(
      http.get('*/monitor/networks/n2/artifacts', () =>
        HttpResponse.json({
          snapshots: 3,
          latest: snap(2, '03'),
          websites: 0,
          newWebsites: 0,
          certificates: 0,
          newCertificates: 0,
          userAgents: 0,
          newUserAgents: 0,
          dnsNames: 1,
          newDnsNames: 1,
        })
      ),
      http.get('*/monitor/networks/n2/artifacts/websites', () =>
        HttpResponse.json({ data: [], page: 1, pageSize: 50, total: 0, totalPages: 0 })
      ),
      http.get('*/monitor/networks/n2/artifacts/dns-names', () =>
        HttpResponse.json({
          data: [
            {
              dnsName: {
                name: 'xk3j9qpz.bad',
                types: ['A'],
                lookups: 4,
                answered: false,
                responseCodes: ['NXDOMAIN'],
                resolvedTo: [],
                servers: ['10.0.0.53'],
                serverCount: 1,
              },
              seen: {
                first: snap(2, '03'),
                last: snap(2, '03'),
                seenIn: 1,
                snapshotCount: 3,
                newInLatest: true,
              },
            },
          ],
          page: 1,
          pageSize: 50,
          total: 1,
          totalPages: 1,
        })
      )
    );
    render(
      <MemoryRouter>
        <NetworkArtifacts networkId="n2" snapshotCount={3} />
      </MemoryRouter>
    );
    const nav = await screen.findByRole('navigation', { name: 'Network artifact sections' });
    const dns = await within(nav).findByRole('button', { name: /DNS lookups/ });
    expect(within(dns).getByLabelText('1 new')).toBeInTheDocument();
    fireEvent.click(dns);
    expect(await screen.findByText('xk3j9qpz.bad')).toBeInTheDocument();
    expect(screen.getByText('NXDOMAIN')).toBeInTheDocument();
    expect(screen.getByText('New')).toBeInTheDocument();
  });
});
