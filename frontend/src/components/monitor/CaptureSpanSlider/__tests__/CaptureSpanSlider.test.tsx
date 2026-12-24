import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import { CaptureSpanSlider } from '../CaptureSpanSlider';

const ordered = [1, 2, 3, 4].map(
  n =>
    ({
      id: `s${n}`,
      fileId: `f${n}`,
      fileName: `week${n}.pcap`,
      snapshotOrder: n,
      startTime: null,
    }) as NetworkSnapshot
);

describe('CaptureSpanSlider (#367)', () => {
  it('says which captures the map covers, with a handle for each end', () => {
    render(<CaptureSpanSlider ordered={ordered} span={{ from: 1, to: 2 }} onChange={vi.fn()} />);
    expect(screen.getByText('Captures 2 to 3 of 4')).toBeInTheDocument();
    expect(screen.getByRole('slider', { name: 'First capture shown' })).toHaveAttribute(
      'aria-valuenow',
      '1'
    );
    expect(screen.getByRole('slider', { name: 'Last capture shown' })).toHaveAttribute(
      'aria-valuenow',
      '2'
    );
  });

  it('moves a handle with the keyboard, and goes back to every capture', async () => {
    const onChange = vi.fn();
    render(<CaptureSpanSlider ordered={ordered} span={{ from: 1, to: 2 }} onChange={onChange} />);
    screen.getByRole('slider', { name: 'Last capture shown' }).focus();
    await userEvent.keyboard('{ArrowRight}');
    expect(onChange).toHaveBeenLastCalledWith({ from: 1, to: 3 });

    await userEvent.click(screen.getByRole('button', { name: 'All captures' }));
    expect(onChange).toHaveBeenLastCalledWith({ from: 0, to: 3 });
  });

  it('offers no reset when it already covers every capture', () => {
    render(<CaptureSpanSlider ordered={ordered} span={{ from: 0, to: 3 }} onChange={vi.fn()} />);
    expect(screen.queryByRole('button', { name: 'All captures' })).not.toBeInTheDocument();
  });
});

describe('CaptureSpanSlider, kept by its page', () => {
  it('keeps the handle focused across several key presses', async () => {
    const { Harness } = await import('./harness');
    render(<Harness />);
    const last = screen.getByRole('slider', { name: 'Last capture shown' });
    last.focus();
    await userEvent.keyboard('{ArrowLeft}{ArrowLeft}');
    expect(screen.getByText('Captures 1 to 2 of 4')).toBeInTheDocument();
    expect(document.activeElement).toBe(screen.getByRole('slider', { name: 'Last capture shown' }));
  });
});
