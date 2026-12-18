import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi } from 'vitest';
import { AnonymisedExportDrawer } from '../AnonymisedExportDrawer';
import { anonymisedExportService } from '@/features/anonymisedExport/anonymisedExportService';

vi.mock('@/features/anonymisedExport/anonymisedExportService', () => ({
  anonymisedExportService: {
    list: vi.fn(),
    create: vi.fn(),
    remove: vi.fn(),
    downloadUrl: (id: string) => `/api/v1/anonymised-exports/${id}/download`,
    mappingUrl: (id: string) => `/api/v1/anonymised-exports/${id}/mapping`,
    conversationsUrl: (id: string) => `/api/v1/anonymised-exports/${id}/conversations`,
  },
}));

const service = vi.mocked(anonymisedExportService);
const done = {
  id: 'e1', fileId: 'f1', status: 'DONE' as const, keepVendorPrefix: false, keepPayload: ['dns'],
  createdAt: '2026-12-18T03:00:00Z', packetCount: 38, addressCount: 3, macCount: 3, nameCount: 0,
};

describe('AnonymisedExportDrawer (#1485)', () => {
  beforeEach(() => vi.clearAllMocks());

  it('starts an export with what to keep, and shows its key once', async () => {
    service.list.mockResolvedValueOnce([]).mockResolvedValue([done]);
    service.create.mockResolvedValue({ ...done, status: 'PENDING', key: 'ab'.repeat(32) });
    render(<AnonymisedExportDrawer fileId="f1" show onHide={() => {}} />);

    await userEvent.click(await screen.findByLabelText(/^DNS/));
    await userEvent.click(screen.getByRole('button', { name: 'Start export' }));

    await waitFor(() =>
      expect(service.create).toHaveBeenCalledWith('f1', { keepVendorPrefix: false, keepPayload: ['dns'], key: undefined }),
    );
    expect(await screen.findByTestId('anonymised-key')).toHaveTextContent('ab'.repeat(32));
    expect(await screen.findByRole('link', { name: /Download pcap/ })).toHaveAttribute(
      'href', '/api/v1/anonymised-exports/e1/download');
    expect(screen.getByText(/3 addresses/)).toBeInTheDocument();
  });

  it('shows a bad key next to the field', async () => {
    service.list.mockResolvedValue([]);
    service.create.mockRejectedValue({ response: { status: 400, data: { validationErrors: { key: 'A key is 64 hex characters' } } } });
    render(<AnonymisedExportDrawer fileId="f1" show onHide={() => {}} />);
    await userEvent.type(screen.getByLabelText(/Reuse a key/), 'zz');
    await userEvent.click(screen.getByRole('button', { name: 'Start export' }));
    expect(await screen.findByText('A key is 64 hex characters')).toBeInTheDocument();
  });

  it('exports what the page shows by default when it is filtered, or the whole capture when asked', async () => {
    service.list.mockResolvedValue([]);
    service.create.mockResolvedValue({ ...done, status: 'PENDING', key: 'cd'.repeat(32) });
    render(<AnonymisedExportDrawer fileId="f1" show onHide={() => {}} filterQuery="srcIp=10.0.0.5" shownCount={3} />);

    expect(await screen.findByLabelText('What this page shows (3 conversations)')).toBeChecked();
    await userEvent.click(screen.getByRole('button', { name: 'Start export' }));
    await waitFor(() => expect(service.create).toHaveBeenLastCalledWith('f1', expect.objectContaining({ filterQuery: 'srcIp=10.0.0.5' })));

    await userEvent.click(screen.getByLabelText('The whole capture'));
    await userEvent.click(screen.getByRole('button', { name: 'Start export' }));
    await waitFor(() => expect(service.create).toHaveBeenLastCalledWith('f1', expect.objectContaining({ filterQuery: undefined })));
  });
});
