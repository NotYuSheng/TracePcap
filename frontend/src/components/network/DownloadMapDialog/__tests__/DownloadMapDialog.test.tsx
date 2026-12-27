import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { DownloadMapDialog } from '../DownloadMapDialog';

/** The view's wiring: the download button only opens the dialog; the dialog saves. */
function Harness({ save }: { save: () => void }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button onClick={() => setOpen(true)}>Download map</button>
      <DownloadMapDialog open={open} onDownload={save} onCancel={() => setOpen(false)} />
    </>
  );
}

describe('DownloadMapDialog (#1632)', () => {
  it('saves nothing until Download, then saves once and closes', async () => {
    const save = vi.fn();
    render(<Harness save={save} />);
    await userEvent.click(screen.getByRole('button', { name: 'Download map' }));
    expect(screen.getByRole('dialog', { name: 'Download network map?' })).toBeInTheDocument();
    expect(screen.getByText('Node labels')).toBeInTheDocument();
    expect(save).not.toHaveBeenCalled();

    await userEvent.click(screen.getByRole('button', { name: 'Download' }));
    expect(save).toHaveBeenCalledTimes(1);
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('Cancel and Escape close it without saving', async () => {
    const save = vi.fn();
    render(<Harness save={save} />);
    await userEvent.click(screen.getByRole('button', { name: 'Download map' }));
    await userEvent.click(screen.getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();

    await userEvent.click(screen.getByRole('button', { name: 'Download map' }));
    await userEvent.keyboard('{Escape}');
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(save).not.toHaveBeenCalled();
  });
});
