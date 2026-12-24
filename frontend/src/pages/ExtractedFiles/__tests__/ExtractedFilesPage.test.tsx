import { render, screen } from '@testing-library/react';
import { MemoryRouter, useOutletContext } from 'react-router-dom';
import { describe, expect, it, vi, beforeEach } from 'vitest';
import { ExtractedFilesPage } from '../ExtractedFilesPage';

const PANE = {
  icon: 'bi-file-earmark-arrow-down',
  title: 'Files',
  blurb: 'Files carried in the traffic.',
  source: 'tshark and Tika',
  measuredTitle: 'How files are found',
};
import {
  getExtractedFiles,
  getExtractionWarnings,
} from '@features/extractedFiles/services/extractedFilesService';

vi.mock('react-router-dom', async importOriginal => ({
  ...(await importOriginal<typeof import('react-router-dom')>()),
  useOutletContext: vi.fn(),
}));
vi.mock('@features/extractedFiles/services/extractedFilesService', () => ({
  getExtractedFiles: vi.fn(),
  getExtractionWarnings: vi.fn(),
  getDownloadUrl: vi.fn(),
  getPreviewUrl: vi.fn(),
}));
vi.mock('@/features/me/useMe', () => ({ usePermission: () => ({ allowed: true }) }));

const warnings = (over: Record<string, unknown> = {}) => ({
  status: 'DONE',
  error: null,
  matchLimitConversationIds: [],
  conversationLimitSkippedCount: 0,
  conversationLimitSkippedIds: [],
  sizeLimitFiles: [],
  maxMatchesPerStream: 10,
  maxStreamConversations: 10,
  maxFileSizeMb: 10,
  ...over,
});

describe('ExtractedFilesPage: extraction after the analysis (#1372)', () => {
  beforeEach(() => {
    vi.mocked(useOutletContext).mockReturnValue({ fileId: 'f1', data: {} });
    vi.mocked(getExtractedFiles).mockResolvedValue([]);
  });

  it('says extraction is still running, and reloads when it ends', async () => {
    vi.mocked(getExtractionWarnings)
      .mockResolvedValueOnce(warnings({ status: 'RUNNING' }) as never)
      .mockResolvedValue(warnings() as never);
    render(<MemoryRouter><ExtractedFilesPage pane={PANE} /></MemoryRouter>);
    expect(await screen.findByTestId('extraction-running')).toBeInTheDocument();
    await vi.waitFor(() => expect(screen.queryByTestId('extraction-running')).not.toBeInTheDocument(), {
      timeout: 5000,
    });
    expect(vi.mocked(getExtractedFiles).mock.calls.length).toBeGreaterThan(1);
  });

  it('says extraction failed, and that the rest of the analysis is complete', async () => {
    vi.mocked(getExtractionWarnings).mockResolvedValue(
      warnings({ status: 'FAILED', error: 'could not prepare statement' }) as never
    );
    render(<MemoryRouter><ExtractedFilesPage pane={PANE} /></MemoryRouter>);
    const alert = await screen.findByTestId('extraction-failed');
    expect(alert).toHaveTextContent('could not prepare statement');
    expect(alert).toHaveTextContent('The rest of the analysis is complete');
  });
});
