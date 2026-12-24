import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Outlet, Route, Routes } from 'react-router-dom';
import { vi } from 'vitest';
import { HuntPage } from '../HuntPage';
import { huntService } from '@/features/hunt/huntService';
import { formatBytes } from '@/utils/formatters';

vi.mock('@/features/hunt/huntService', async importOriginal => {
  const real = await importOriginal<typeof import('@/features/hunt/huntService')>();
  return {
    ...real,
    huntService: { sources: vi.fn(), run: vi.fn(), saved: vi.fn(), save: vi.fn(), update: vi.fn(), remove: vi.fn() },
  };
});

const svc = vi.mocked(huntService);

function renderPage() {
  return render(
    <MemoryRouter initialEntries={['/analysis/f1/hunt']}>
      <Routes>
        <Route path="/analysis/:fileId" element={<Outlet context={{ fileId: 'f1' }} />}>
          <Route path="hunt" element={<HuntPage />} />
        </Route>
      </Routes>
    </MemoryRouter>,
  );
}

describe('HuntPage (#1491)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    svc.sources.mockResolvedValue([
      {
        key: 'conversations', label: 'Conversations', description: 'Every flow',
        fields: [{ key: 'srcIp', label: 'Source address', kind: 'ADDRESS' }, { key: 'dstPort', label: 'Destination port', kind: 'NUMBER' }],
        measures: [{ key: 'count', label: 'Conversations' }, { key: 'bytes', label: 'Bytes' }, { key: 'destinations', label: 'Distinct destinations' }],
      },
    ]);
    svc.run.mockResolvedValue({
      columns: [
        { key: 'srcIp', label: 'Source address', role: 'group', kind: 'ADDRESS' },
        { key: 'bytes', label: 'Bytes', role: 'measure', kind: 'NUMBER' },
      ],
      rows: [['10.0.0.5', 2048]],
      truncated: false,
    });
  });

  it('runs a starter, shows the answer, and a cell narrows the hunt to its value', async () => {
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: 'Top talkers by bytes' }));
    expect(svc.run).toHaveBeenCalledWith('f1', expect.objectContaining({ source: 'conversations', groupBy: ['srcIp'] }));
    expect(await screen.findByText(formatBytes(2048))).toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: 'Only source address = 10.0.0.5' }));
    await waitFor(() => expect(svc.run).toHaveBeenLastCalledWith('f1', expect.objectContaining({
      filters: [{ field: 'srcIp', op: 'eq', value: '10.0.0.5' }],
    })));
  });

  it('shows what the backend refused next to the condition', async () => {
    svc.run.mockRejectedValue({ response: { status: 400, data: { validationErrors: { 'filters[0]': 'A whole number' } } } });
    renderPage();
    await userEvent.click(await screen.findByRole('button', { name: /Add a condition/ }));
    await userEvent.selectOptions(screen.getByLabelText('Field'), 'dstPort');
    await userEvent.type(screen.getByLabelText('Value'), 'https');
    await userEvent.click(screen.getByRole('button', { name: 'Run' }));
    expect(await screen.findByText('A whole number')).toBeInTheDocument();
  });

  it('lists each sort choice once, and adding a condition does not run the hunt', async () => {
    renderPage();
    await screen.findByRole('button', { name: /Add a condition/ });
    const labels = () =>
      Array.from((screen.getByLabelText('Sort by') as HTMLSelectElement).options).map(o => o.text);
    expect(labels()).toEqual(['Conversations']);
    await userEvent.click(screen.getByRole('button', { name: 'Bytes' }));
    expect(labels()).toEqual(['Conversations', 'Bytes']);

    await userEvent.click(screen.getByRole('button', { name: /Add a condition/ }));
    expect(screen.getAllByTestId('hunt-filter')).toHaveLength(1);
    expect(svc.run).not.toHaveBeenCalled();
  });
});
