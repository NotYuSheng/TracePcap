import { fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi, beforeEach } from 'vitest';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import { insightsService } from '@/features/insights/services/insightsService';
import { fromZonedInputValue } from '@/utils/formatters/time';
import { SnapshotStartTime } from '../SnapshotStartTime';

vi.mock('@/features/insights/services/insightsService', () => ({
  insightsService: { setSnapshotStartTime: vi.fn() },
}));
const setStart = vi.mocked(insightsService.setSnapshotStartTime);

const snapshot = (over: Partial<NetworkSnapshot> = {}): NetworkSnapshot =>
  ({
    id: 's1',
    fileId: 'f1',
    fileName: 'week5.pcap',
    snapshotOrder: 0,
    startTime: '2024-01-05T09:00:00Z',
    endTime: null,
    ...over,
  }) as NetworkSnapshot;

describe('SnapshotStartTime (#359)', () => {
  beforeEach(() => {
    setStart.mockReset();
    setStart.mockResolvedValue(snapshot());
  });

  it('sets the real start in the drawer, then reloads the network', async () => {
    const reload = vi.fn();
    render(<SnapshotStartTime networkId="n" snapshot={snapshot()} onTimelineChanged={reload} />);
    expect(screen.getByText('from its first packet')).toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: 'Correct the time' }));
    fireEvent.change(screen.getByLabelText(/When it really started/), {
      target: { value: '2024-01-26T09:00:00' },
    });
    await userEvent.click(screen.getByRole('button', { name: 'Save' }));

    expect(setStart).toHaveBeenCalledWith('n', 's1', fromZonedInputValue('2024-01-26T09:00:00'));
    expect(reload).toHaveBeenCalled();
  });

  it('says when the time was set by hand, and can go back to the capture’s own', async () => {
    const reload = vi.fn();
    render(
      <SnapshotStartTime
        networkId="n"
        snapshot={snapshot({
          startTime: '2024-01-26T09:00:00Z',
          startTimeOverridden: true,
          capturedStartTime: '2024-01-05T09:00:00Z',
        })}
        onTimelineChanged={reload}
      />
    );
    expect(screen.getByText(/set by hand; its packets say/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Correct the time' }));
    await userEvent.click(screen.getByRole('button', { name: 'Use its own time again' }));
    expect(setStart).toHaveBeenCalledWith('n', 's1', null);
    expect(reload).toHaveBeenCalled();
  });
});
