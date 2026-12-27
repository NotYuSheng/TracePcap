import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { describe, expect, it, vi } from 'vitest';
import { server } from '@/test/msw';
import { MapArrangementsDrawer } from '../MapArrangementsDrawer';
import { normalizeMapEdits } from '../../services/networkMapEdits';

const current = normalizeMapEdits({ placements: { '10.0.0.5': 'user:dmz' } });
const saved = {
  id: 'a1', name: 'For the briefing', savedAt: '2026-12-25T09:00:00Z', savedBy: 'alice',
  groups: 1, placements: 3, notes: 2,
};

describe('MapArrangementsDrawer', () => {
  it('saves the map as it is under a name, and lists it', async () => {
    let list: unknown[] = [];
    let body: unknown = null;
    server.use(
      http.get('*/files/f1/network-map-arrangements', () => HttpResponse.json(list)),
      http.post('*/files/f1/network-map-arrangements', async ({ request }) => {
        body = await request.json();
        list = [saved];
        return HttpResponse.json(saved, { status: 201 });
      })
    );
    const user = userEvent.setup();
    render(<MapArrangementsDrawer fileId="f1" current={current} canEdit onApply={vi.fn()} onHide={vi.fn()} />);
    expect(await screen.findByTestId('map-arrangements-empty')).toBeInTheDocument();
    await user.type(screen.getByLabelText('Save the map as it is'), 'For the briefing');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(body).toEqual({ name: 'For the briefing', edits: current }));
    const items = await screen.findByTestId('map-arrangements');
    expect(within(items).getByText('For the briefing')).toBeInTheDocument();
    expect(items).toHaveTextContent('1 group, 3 moved devices, 2 notes');
  });

  it('applies a saved arrangement as the map, and says a reused name replaces it', async () => {
    server.use(
      http.get('*/files/f1/network-map-arrangements', () => HttpResponse.json([saved])),
      http.get('*/files/f1/network-map-arrangements/a1', () =>
        HttpResponse.json({ ...saved, edits: { placements: { '10.0.0.9': 'user:lab' } } })
      )
    );
    const onApply = vi.fn();
    const onHide = vi.fn();
    const user = userEvent.setup();
    render(<MapArrangementsDrawer fileId="f1" current={current} canEdit onApply={onApply} onHide={onHide} />);
    await user.type(await screen.findByLabelText('Save the map as it is'), 'For the briefing');
    expect(screen.getByRole('button', { name: 'Replace' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Apply' }));
    await waitFor(() => expect(onApply).toHaveBeenCalled());
    expect(onApply.mock.calls[0][0].placements).toEqual({ '10.0.0.9': 'user:lab' });
    expect(onHide).toHaveBeenCalled();
  });

  it('asks before deleting, and offers nothing to change without the permission', async () => {
    server.use(http.get('*/files/f1/network-map-arrangements', () => HttpResponse.json([saved])));
    const { unmount } = render(
      <MapArrangementsDrawer fileId="f1" current={current} canEdit onApply={vi.fn()} onHide={vi.fn()} />
    );
    const user = userEvent.setup();
    await user.click(await screen.findByRole('button', { name: 'Delete “For the briefing”' }));
    expect(await screen.findByText('Delete “For the briefing”?')).toBeInTheDocument();
    unmount();
    render(<MapArrangementsDrawer fileId="f1" current={current} canEdit={false} onApply={vi.fn()} onHide={vi.fn()} />);
    expect(await screen.findByText('For the briefing')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Apply' })).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Save the map as it is')).not.toBeInTheDocument();
  });
});
