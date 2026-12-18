import { render, screen } from '@testing-library/react';
import { vi } from 'vitest';
import { ConversationActivity } from '../ConversationActivity';
import { apiClient } from '@/services/api/client';

describe('ConversationActivity (#430)', () => {
  it('says which way is which, and when the series is partial', async () => {
    vi.spyOn(apiClient, 'get').mockResolvedValue({
      data: {
        start: '2026-01-01T09:00:00Z', end: '2026-01-01T09:01:40Z', bucketMs: 10_000, packetsStored: 3, packetCount: 9,
        buckets: Array.from({ length: 10 }, (_, i) => ({ at: `2026-01-01T09:00:${String(i * 10).padStart(2, '0')}Z`, sent: i === 0 ? 100 : 0, received: i === 5 ? 1000 : 0, packets: i === 0 || i === 5 ? 1 : 0 })),
      },
    });
    render(<ConversationActivity conversationId="c1" source="10.0.0.5" destination="1.2.3.4" />);
    expect(await screen.findByTestId('conversation-activity')).toHaveTextContent('sent by 10.0.0.5 above');
    expect(screen.getByText(/Drawn from 3 of its 9 packets/)).toBeInTheDocument();
    expect(apiClient.get).toHaveBeenCalledWith(expect.stringContaining('/conversations/detail/c1/activity'), expect.anything());
  });
});
