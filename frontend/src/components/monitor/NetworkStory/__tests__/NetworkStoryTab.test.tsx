import { describe, expect, it, vi, beforeEach } from 'vitest';
import { render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { NetworkStoryTab } from '../NetworkStoryTab';
import { networkStoryService } from '@/features/monitor/services/networkStoryService';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';

vi.mock('@/features/monitor/services/networkStoryService', () => ({
  networkStoryService: { latest: vi.fn() },
}));
vi.mock('@/features/aiJobs/aiJobsService', () => ({
  aiJobsService: { list: vi.fn().mockResolvedValue([]), get: vi.fn(), startNetworkStory: vi.fn() },
}));
vi.mock('@/features/me/useMe', () => ({ usePermission: () => ({ allowed: true }) }));

const snap = (id: string, order: number) =>
  ({
    id,
    snapshotOrder: order,
    fileName: `week${order + 1}.pcap`,
    startTime: null,
    addedAt: '2026-01-01T00:00:00Z',
  }) as unknown as NetworkSnapshot;
const ordered = [snap('s1', 0), snap('s2', 1), snap('s3', 2)];

const latest = vi.mocked(networkStoryService.latest);

describe('NetworkStoryTab', () => {
  beforeEach(() => latest.mockReset());

  it('asks for the whole timeline by default, and offers to write it when there is none', async () => {
    latest.mockResolvedValue(null);
    render(
      <MemoryRouter>
        <NetworkStoryTab networkId="n" ordered={ordered} />
      </MemoryRouter>
    );
    await waitFor(() => expect(latest).toHaveBeenCalledWith('n', { from: 's1', to: 's3' }));
    expect(await screen.findByTestId('network-story-empty')).toHaveTextContent(
      'No story for snapshots 1 to 3 yet'
    );
    expect(screen.getByRole('button', { name: /Write the story/ })).toBeInTheDocument();
  });

  it("opens on one capture from a capture's link, and shows its story with the correlations", async () => {
    latest.mockResolvedValue({
      id: 'st',
      networkId: 'n',
      fromSnapshotId: 's2',
      toSnapshotId: 's2',
      fromNumber: 2,
      toNumber: 2,
      snapshotCount: 1,
      generatedAt: '2026-12-25T09:00:00Z',
      status: 'COMPLETED',
      audience: 'TECHNICAL',
      focus: 'SECURITY',
      story: {
        headline: 'Week 2 brought a rogue WireGuard tunnel',
        narrative: [{ title: 'What changed', content: 'A new device.', type: 'summary' }],
        highlights: [],
        timeline: [],
        agentHypotheses: [
          { hypothesis: 'A rogue tunnel', status: 'SUPPORTED', confidence: 'HIGH', evidence: 'x' },
        ],
        agentSteps: [],
        correlations: [
          {
            externalEvent: 'Audit memo',
            networkChange: 'Gateway reverted',
            explanation: 'Staff complied.',
          },
        ],
      },
    } as never);
    render(
      <MemoryRouter>
        <NetworkStoryTab networkId="n" ordered={ordered} initial={{ from: 's2', to: 's2' }} />
      </MemoryRouter>
    );
    await waitFor(() => expect(latest).toHaveBeenCalledWith('n', { from: 's2', to: 's2' }));
    expect(await screen.findByText('Week 2 brought a rogue WireGuard tunnel')).toBeInTheDocument();
    expect(screen.getByTestId('network-story-head')).toHaveTextContent('The story of snapshot 2');
    expect(screen.getByTestId('network-story-correlations')).toHaveTextContent('Audit memo');
    expect(screen.getByRole('button', { name: /Regenerate/ })).toBeInTheDocument();
    // No chat on a network yet: the briefing has no "Ask" buttons.
    expect(screen.queryByText(/Ask about this section/)).not.toBeInTheDocument();
  });

  it('survives a story stored with a malformed reply (sections without titles, odd timeline)', async () => {
    latest.mockResolvedValue({
      id: 'st', networkId: 'n', fromSnapshotId: 's1', toSnapshotId: 's3', fromNumber: 1, toNumber: 3,
      snapshotCount: 3, generatedAt: '2026-12-25T09:00:00Z', status: 'COMPLETED',
      story: {
        headline: 'Still readable',
        narrative: [{ content: 'no title', type: 'summary' }, 'junk'],
        highlights: 'not a list',
        timeline: [{ timestamp: '2024-02-19', title: 'string time' }],
      },
    } as never);
    render(<MemoryRouter><NetworkStoryTab networkId="n" ordered={ordered} /></MemoryRouter>);
    expect(await screen.findByText('Still readable')).toBeInTheDocument();
  });
});
