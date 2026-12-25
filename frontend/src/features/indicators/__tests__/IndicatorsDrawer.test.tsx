import { render, screen, within, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { describe, expect, it, vi } from 'vitest';
import { server } from '@/test/msw';
import { IndicatorsDrawer } from '../IndicatorsDrawer';
import { indicatorsService } from '../indicatorsService';

const C2 = {
  type: 'IPV4_ADDR', value: '93.152.209.36', confidence: 90, sources: ['C2, from an IDS rule'],
  firstSeen: '2026-11-10T09:00:00Z', lastSeen: '2026-11-10T10:30:00Z', malware: ['NetSupport RAT'], techniques: ['T1219'],
};

describe('IndicatorsDrawer (#1489)', () => {
  it('lists the indicators and downloads the STIX bundle', async () => {
    const download = vi.spyOn(indicatorsService, 'download').mockResolvedValue(undefined);
    server.use(http.get('*/files/f1/indicators', () => HttpResponse.json([C2])));
    render(<IndicatorsDrawer show onHide={() => {}} fileId="f1" canDownload />);
    const table = await screen.findByTestId('indicators-table');
    expect(within(table).getByText('93.152.209.36')).toBeInTheDocument();
    expect(within(table).getByText('NetSupport RAT')).toBeInTheDocument();
    expect(within(table).getByText('T1219')).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'STIX 2.1 bundle' }));
    await waitFor(() => expect(download).toHaveBeenCalledWith('f1', 'stix'));
    download.mockRestore();
  });

  it('offers a Zeek Intel file and block lists for sensors (#1698)', async () => {
    const download = vi.spyOn(indicatorsService, 'download').mockResolvedValue(undefined);
    server.use(http.get('*/files/f1/indicators', () => HttpResponse.json([C2])));
    render(<IndicatorsDrawer show onHide={() => {}} fileId="f1" canDownload />);
    await screen.findByTestId('indicators-table');
    const user = userEvent.setup();
    await user.click(screen.getByRole('button', { name: 'For sensors' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Zeek Intel file' }));
    await waitFor(() => expect(download).toHaveBeenCalledWith('f1', 'zeek-intel'));
    await user.click(screen.getByRole('button', { name: 'For sensors' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Block list: domains (DNS filter)' }));
    await waitFor(() => expect(download).toHaveBeenCalledWith('f1', 'blocklist-domains'));
    download.mockRestore();
  });

  it('says when there are none, and offers no download', async () => {
    server.use(http.get('*/files/f1/indicators', () => HttpResponse.json([])));
    render(<IndicatorsDrawer show onHide={() => {}} fileId="f1" canDownload />);
    expect(await screen.findByTestId('indicators-empty')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'CSV' })).toBeDisabled();
  });

  it("won't download without the permission", async () => {
    server.use(http.get('*/files/f1/indicators', () => HttpResponse.json([C2])));
    render(<IndicatorsDrawer show onHide={() => {}} fileId="f1" canDownload={false} />);
    await screen.findByTestId('indicators-table');
    expect(screen.getByRole('button', { name: 'STIX 2.1 bundle' })).toBeDisabled();
  });
});
