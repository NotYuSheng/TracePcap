import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { SourceTag } from '../SourceTag';

describe('SourceTag', () => {
  it('names each pill by its section, so two from the same source differ', () => {
    render(
      <>
        <SourceTag id="a" title="LLDP and CDP" source="the device, unchecked">
          a
        </SourceTag>
        <SourceTag id="b" title="What devices announce" source="the device, unchecked">
          b
        </SourceTag>
      </>
    );
    expect(
      screen.getByRole('button', {
        name: 'How this is worked out: LLDP and CDP, from the device, unchecked',
      })
    ).toBeInTheDocument();
    expect(
      screen.getByRole('button', {
        name: 'How this is worked out: What devices announce, from the device, unchecked',
      })
    ).toBeInTheDocument();
  });

  it('opens its explainer with the kind label it is given', async () => {
    render(
      <SourceTag
        id="c"
        title="Investigation Summary"
        source="deterministic checks"
        kind="How it works"
      >
        The ground truth.
      </SourceTag>
    );
    await userEvent.click(screen.getByRole('button', { name: /Investigation Summary/ }));
    expect(await screen.findByText('The ground truth.')).toBeInTheDocument();
    expect(screen.getByText('How it works')).toBeInTheDocument();
  });
});
