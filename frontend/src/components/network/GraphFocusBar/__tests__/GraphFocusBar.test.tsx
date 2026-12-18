import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { vi } from 'vitest';
import { GraphFocusBar } from '../GraphFocusBar';
import type { GraphNode } from '@/features/network/types';

const node = (id: string, hostname?: string) => ({ id, label: id, data: { ip: id, hostname } }) as unknown as GraphNode;
const nodes = [node('10.0.0.5', 'ws-5'), node('93.184.216.34'), node('10.0.0.9')];

describe('GraphFocusBar (#647)', () => {
  it('names the focus, changes depth, says it is what the capture saw, and asks for a route', async () => {
    const onChange = vi.fn();
    render(
      <GraphFocusBar focus={{ kind: 'hops', ids: ['10.0.0.5'], depth: 1 }} onChange={onChange} nodes={nodes} shown={3} empty={false} />,
    );
    expect(screen.getByTestId('graph-focus-bar')).toHaveTextContent('ws-5 (10.0.0.5)');
    expect(screen.getByText(/as seen in this capture/)).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText('Hops'), '2');
    expect(onChange).toHaveBeenLastCalledWith({ kind: 'hops', ids: ['10.0.0.5'], depth: 2 });
    await userEvent.type(screen.getByLabelText('Route to another host'), '93.184.216.34');
    await userEvent.click(screen.getByRole('button', { name: 'Show route' }));
    expect(onChange).toHaveBeenLastCalledWith({ kind: 'path', from: '10.0.0.5', to: '93.184.216.34' });
    await userEvent.click(screen.getByRole('button', { name: 'Show everything' }));
    expect(onChange).toHaveBeenLastCalledWith(null);
  });

  it('says when nothing connects a route', () => {
    render(
      <GraphFocusBar focus={{ kind: 'path', from: '10.0.0.5', to: '10.0.0.9' }} onChange={() => {}} nodes={nodes} shown={0} empty />,
    );
    expect(screen.getByTestId('graph-focus-bar')).toHaveTextContent('Nothing in this capture connects');
  });
});
