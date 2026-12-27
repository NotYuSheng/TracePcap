/**
 * One Escape closes exactly one layer (#817, CLAUDE.md): a popover inside a dialog closes first,
 * and the dialog only on the next press.
 */
import { act, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { afterEach, describe, expect, it } from 'vitest';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogTitle } from '@/components/ui/dialog';
import { useEscapeLayerRoot, __resetEscapeLayers } from '@utils/useEscapeLayer';
import { EscapableOverlayTrigger } from '../EscapableOverlayTrigger';

function Help() {
  return (
    <EscapableOverlayTrigger
      trigger="click"
      placement="right"
      overlay={<div id="help-popover">HELP TEXT</div>}
    >
      <Button aria-label="About this">i</Button>
    </EscapableOverlayTrigger>
  );
}

function Root({ children }: { children: React.ReactNode }) {
  useEscapeLayerRoot();
  return <>{children}</>;
}

function HelpInModal() {
  const [show, setShow] = useState(true);
  return (
    <Dialog open={show} onOpenChange={open => !open && setShow(false)}>
      <DialogContent aria-describedby={undefined}>
        <DialogTitle>Dialog</DialogTitle>
        MODAL BODY
        <Help />
      </DialogContent>
    </Dialog>
  );
}

const settle = () =>
  act(async () => {
    await new Promise(r => setTimeout(r, 400));
  });

describe('EscapableOverlayTrigger', () => {
  it('opens and closes on its trigger', async () => {
    render(
      <Root>
        <Help />
      </Root>
    );
    await userEvent.click(screen.getByLabelText('About this'));
    expect(screen.getByText('HELP TEXT')).toBeInTheDocument();
    await userEvent.click(screen.getByLabelText('About this'));
    await settle();
    expect(screen.queryByText('HELP TEXT')).not.toBeInTheDocument();
  });

  afterEach(() => __resetEscapeLayers());

  it('opens on click and closes on Escape', async () => {
    render(
      <Root>
        <Help />
      </Root>
    );

    await userEvent.click(screen.getByLabelText('About this'));
    expect(screen.getByText('HELP TEXT')).toBeInTheDocument();

    await userEvent.keyboard('{Escape}');
    await settle();
    expect(screen.queryByText('HELP TEXT')).not.toBeInTheDocument();
  });

  it('inside a Modal, the first Escape closes only the popover, the second the modal', async () => {
    render(
      <Root>
        <HelpInModal />
      </Root>
    );
    await userEvent.click(screen.getByLabelText('About this'));
    expect(screen.getByText('HELP TEXT')).toBeInTheDocument();

    await userEvent.keyboard('{Escape}');
    await settle();
    expect(screen.queryByText('HELP TEXT')).not.toBeInTheDocument();
    expect(screen.getByText('MODAL BODY')).toBeInTheDocument();

    await userEvent.keyboard('{Escape}');
    await settle();
    expect(screen.queryByText('MODAL BODY')).not.toBeInTheDocument();
  });
});
