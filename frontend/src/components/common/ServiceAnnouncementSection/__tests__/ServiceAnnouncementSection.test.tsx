import { render, screen } from '@testing-library/react';
import { http, HttpResponse } from 'msw';
import { describe, expect, it } from 'vitest';
import { server } from '@/test/msw';
import { ServiceAnnouncementSection } from '../ServiceAnnouncementSection';

describe('ServiceAnnouncementSection (#1458, #343, #1460)', () => {
  it('shows what the device advertises: kind, name, model and services', async () => {
    server.use(
      http.get('*/files/f1/hosts/10.0.0.40/service-announcements', () =>
        HttpResponse.json([
          { protocol: 'mDNS', kind: 'Media device', model: 'Chromecast Ultra', name: 'Living Room TV',
            services: ['_googlecast._tcp'], details: { md: 'Chromecast Ultra', fn: 'Living Room TV' }, seen: 3 },
        ])
      )
    );
    render(<ServiceAnnouncementSection fileId="f1" ip="10.0.0.40" />);
    expect(await screen.findByText('What it advertises')).toBeInTheDocument();
    expect(screen.getByText('Media device')).toBeInTheDocument();
    expect(screen.getByText('Living Room TV', { selector: 'strong' })).toBeInTheDocument();
    expect(screen.getByText('_googlecast._tcp')).toBeInTheDocument();
    expect(screen.getByText('3 announcements')).toBeInTheDocument();
  });

  it('shows nothing for a host that advertised nothing', async () => {
    let asked = false;
    server.use(http.get('*/files/f1/hosts/10.0.0.9/service-announcements', () => { asked = true; return HttpResponse.json([]); }));
    render(<ServiceAnnouncementSection fileId="f1" ip="10.0.0.9" />);
    await new Promise(r => setTimeout(r, 50));
    expect(asked).toBe(true);
    expect(screen.queryByTestId('host-service-announcements')).toBeNull();
  });

  it("warns of an SNMP agent's clear-text community and of writes to it (#1462)", async () => {
    server.use(
      http.get('*/files/f1/hosts/10.0.0.254/service-announcements', () =>
        HttpResponse.json([
          { protocol: 'SNMP', kind: 'Network device', model: 'Cisco IOS Software, C2960', name: 'core-sw-1', services: [],
            details: { sysdescr: 'Cisco IOS Software, C2960', syslocation: 'Server room', community: 'a default community (public), in clear text',
              'set-requests': '1' }, seen: 3 },
        ])
      )
    );
    render(<ServiceAnnouncementSection fileId="f1" ip="10.0.0.254" />);
    expect(await screen.findByTestId('snmp-warning')).toHaveTextContent(
      'Something wrote to it over SNMP, and its community string travels in clear text (v1/v2c).');
    expect(screen.getByText('Server room')).toBeInTheDocument();
    expect(screen.getAllByText('Cisco IOS Software, C2960')).toHaveLength(1);
  });
});
