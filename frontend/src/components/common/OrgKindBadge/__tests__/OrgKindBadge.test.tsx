import { describe, it, expect } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { OrgKindBadge } from '../OrgKindBadge';

describe('OrgKindBadge', () => {
  it('names the kind and explains how it was read', async () => {
    render(<OrgKindBadge kind="HOSTING" id="t" />);
    expect(screen.getByTestId('org-kind')).toHaveTextContent('Hosting');
    await userEvent.click(screen.getByRole('button', { name: 'About the organisation type' }));
    expect(await screen.findByText(/Anyone can rent one/)).toBeInTheDocument();
    expect(screen.getByText(/no badge doesn't mean an ordinary/)).toBeInTheDocument();
  });

  it('shows the CDN kind as Cloud / CDN', () => {
    render(<OrgKindBadge kind="CDN" id="t" />);
    expect(screen.getByTestId('org-kind')).toHaveTextContent('Cloud / CDN');
  });

  it('renders nothing for an unknown or missing kind', () => {
    const { container, rerender } = render(<OrgKindBadge kind={null} id="t" />);
    expect(container).toBeEmptyDOMElement();
    rerender(<OrgKindBadge kind="SOMETHING_NEW" id="t" />);
    expect(container).toBeEmptyDOMElement();
  });
});
