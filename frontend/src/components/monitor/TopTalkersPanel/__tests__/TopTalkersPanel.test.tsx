import { render, screen } from '@testing-library/react';
import { vi } from 'vitest';
import { TopTalkersPanel } from '../TopTalkersPanel';
import { apiClient } from '@/services/api/client';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';

const snaps = [
  { id: 's1', fileName: 'week1.pcap', startTime: null },
  { id: 's2', fileName: 'week2.pcap', startTime: null },
] as unknown as NetworkSnapshot[];
const MB = 1_048_576;

describe('TopTalkersPanel (#429)', () => {
  it('marks what a spike event would: past the ratio and the floor', async () => {
    vi.spyOn(apiClient, 'get').mockResolvedValue({
      data: [
        {
          ip: '10.0.0.5',
          sent: 20 * MB,
          received: MB,
          total: 21 * MB,
          flows: 9,
          usualSent: MB,
          usualTotal: 2 * MB,
          sentRatio: 20,
          totalRatio: 10.5,
          local: true,
        },
        {
          ip: '10.0.0.6',
          sent: 3000,
          received: 100,
          total: 3100,
          flows: 2,
          usualSent: 100,
          usualTotal: 200,
          sentRatio: 30,
          totalRatio: 15.5,
          local: true,
        },
        {
          ip: '10.0.0.7',
          sent: 10,
          received: 10,
          total: 20,
          flows: 1,
          usualSent: null,
          usualTotal: null,
          sentRatio: null,
          totalRatio: null,
          local: true,
        },
      ],
    });
    render(
      <TopTalkersPanel
        networkId="n1"
        snapshots={snaps}
        settings={{
          inactivityMode: 'SNAPSHOTS',
          inactivityThreshold: 1,
          volumeSpikeRatio: 5,
          volumeSpikeMinBytes: MB,
        }}
      />
    );
    expect(await screen.findByText(/sent 20× its usual/)).toHaveClass('text-destructive');
    expect(screen.getByText(/30× its usual|15.5× its usual/)).not.toHaveClass('text-destructive');
    expect(screen.getByText(/no usual yet/)).toBeInTheDocument();
    expect(apiClient.get).toHaveBeenCalledWith(
      expect.stringContaining('/snapshots/s2/top-talkers'),
      expect.anything()
    );
  });
});
