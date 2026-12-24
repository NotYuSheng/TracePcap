import { render, screen } from '@testing-library/react';
import { vi } from 'vitest';
import { RenderedViewDrawer } from '../RenderedViewDrawer';
import * as svc from '@/features/extractedFiles/services/extractedFilesService';
import type { ExtractedFile } from '@/features/extractedFiles/services/extractedFilesService';

const mail: ExtractedFile = {
  id: 'x1', conversationId: null, filename: 'Invoice.eml', mimeType: 'message/rfc822', fileSize: 10, sha256: null,
  extractionMethod: 'tshark_imf', skippedReason: null, createdAt: '2026-12-18T00:00:00Z',
};

describe('RenderedViewDrawer (#1490)', () => {
  it('shows the email sandboxed, with its headers and attachments', async () => {
    vi.spyOn(svc, 'getRenderedView').mockResolvedValue({
      extractionId: 'x1', kind: 'email', title: 'Invoice', sourceUrl: null, html: '<p>Pay now</p>', inlined: 1,
      missing: ['http://track.example/p.gif'],
      headers: [{ name: 'From', value: 'ben@example.com' }, { name: 'Subject', value: 'Invoice' }],
      attachments: [{ name: 'invoice.pdf', mimeType: 'application/pdf', size: 8, extractionId: 'x2' }],
    });
    render(<RenderedViewDrawer fileId="f1" file={mail} onHide={() => {}} />);

    const frame = await screen.findByTestId('rendered-frame');
    expect(frame).toHaveAttribute('sandbox', ''); // every restriction on: no scripts, forms or navigation
    expect(frame).toHaveAttribute('srcdoc', '<p>Pay now</p>');
    expect(screen.getByTestId('rendered-headers')).toHaveTextContent('ben@example.com');
    expect(screen.getByTestId('rendered-attachments')).toHaveTextContent('invoice.pdf');
    expect(screen.getByText(/1 resource not in the capture/)).toBeInTheDocument();
  });

  it('says why it can’t show one', async () => {
    vi.spyOn(svc, 'getRenderedView').mockRejectedValue({ response: { data: { message: 'too large' } } });
    render(<RenderedViewDrawer fileId="f1" file={mail} onHide={() => {}} />);
    expect(await screen.findByText('too large')).toBeInTheDocument();
  });
});

describe('renderableKind', () => {
  it('knows pages and emails, not an email’s attachments', () => {
    expect(svc.renderableKind(mail)).toBe('email');
    expect(svc.renderableKind({ ...mail, filename: 'invoice.pdf', mimeType: 'application/pdf', parentId: 'x1' })).toBeNull();
    expect(svc.renderableKind({ ...mail, filename: 'index.html', mimeType: 'text/html', extractionMethod: 'tshark_http' }))
      .toBe('page');
  });
});
