import { describe, expect, it, vi } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useStore } from '@/store';
import { DEFAULT_NODE_LABEL_CONFIG } from '@/store/slices/nodeLabelSlice';
import { NodeLabelSettingsModal } from '../NodeLabelSettingsModal';

describe('NodeLabelSettingsModal', () => {
  it('keeps the map’s edge route when the labels are applied (#1633)', async () => {
    useStore
      .getState()
      .setNodeLabelConfig({ ...DEFAULT_NODE_LABEL_CONFIG, edgeRouting: 'straight' });
    const onHide = vi.fn();
    render(<NodeLabelSettingsModal show onHide={onHide} />);

    await userEvent.click(await screen.findByRole('button', { name: 'Apply' }));

    expect(onHide).toHaveBeenCalled();
    expect(useStore.getState().nodeLabelConfig.edgeRouting).toBe('straight');
  });
});
