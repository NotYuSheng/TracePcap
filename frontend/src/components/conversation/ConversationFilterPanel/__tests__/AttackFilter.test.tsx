import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { ConversationFilterPanel } from '../ConversationFilterPanel';
import type { AttackOption, ConversationFacetCounts, ConversationFilters } from '@/features/conversation/types';

const filters: ConversationFilters = {
  ip: '', port: '', payloadContains: '', protocols: [], l7Protocols: [], apps: [], categories: [],
  hasRisks: false, fileTypes: [], riskTypes: [], customSignatures: [], suricataAlerts: [],
  deviceTypes: [], countries: [], sortBy: '', sortDir: 'asc', page: 1, pageSize: 25,
};

const empty = (): ConversationFacetCounts => ({
  protocols: {}, l7Protocols: {}, apps: {}, categories: {}, fileTypes: {}, riskTypes: {},
  customSignatures: {}, suricataAlerts: {}, countries: {}, deviceTypes: {},
});

const OPTIONS: AttackOption[] = [
  { id: 'TA0007', name: 'Discovery', kind: 'TACTIC', tacticId: 'TA0007', alerts: 2 },
  { id: 'T1614', name: 'System Location Discovery', kind: 'TECHNIQUE', tacticId: 'TA0007', alerts: 2 },
  { id: 'TA0011', name: 'Command and Control', kind: 'TACTIC', tacticId: 'TA0011', alerts: 102 },
];

function renderPanel(attackOptions: AttackOption[], f: ConversationFilters = filters) {
  const onFiltersChange = vi.fn();
  render(
    <MemoryRouter>
      <ConversationFilterPanel
        filters={f}
        onFiltersChange={onFiltersChange}
        onClearAll={() => {}}
        protocols={[]} l7Protocols={[]} apps={[]} categories={[]} fileTypes={[]} riskTypes={[]}
        customSignatureOptions={[]} suricataAlertOptions={[]} attackOptions={attackOptions}
        countryOptions={[]} activeFilterCount={0} facetCounts={empty()} defaultOpen
      />
    </MemoryRouter>
  );
  return onFiltersChange;
}

describe('ATT&CK filter (#1480)', () => {
  it("lists the capture's tactics with their techniques under them, and toggles one", async () => {
    const onFiltersChange = renderPanel(OPTIONS);
    const section = await screen.findByTestId('filter-attack');
    expect(within(section).getAllByRole('checkbox')).toHaveLength(3);
    expect(section).toHaveTextContent('T1614System Location Discovery');
    await userEvent.click(within(section).getByRole('checkbox', { name: /TA0011/ }));
    expect(onFiltersChange).toHaveBeenCalledWith({ attack: ['TA0011'] });
  });

  it('shows a chosen id as checked', async () => {
    renderPanel(OPTIONS, { ...filters, attack: ['T1614'] });
    expect(await screen.findByRole('checkbox', { name: /T1614/ })).toBeChecked();
  });

  it('is absent when no alert carries a tag', () => {
    renderPanel([]);
    expect(screen.queryByTestId('filter-attack')).not.toBeInTheDocument();
  });

  it("keeps an active id that isn't listed visible and removable", async () => {
    const onFiltersChange = renderPanel(OPTIONS, { ...filters, attack: ['T1021'] });
    const box = await screen.findByRole('checkbox', { name: /T1021/ });
    expect(box).toBeChecked();
    await userEvent.click(box);
    expect(onFiltersChange).toHaveBeenCalledWith({ attack: [] });
  });

  it('shows the section for an active filter even when the options failed to load', async () => {
    renderPanel([], { ...filters, attack: ['TA0011'] });
    expect(await screen.findByTestId('filter-attack')).toBeInTheDocument();
  });

  it('lists a technique filed under two tactics under each', async () => {
    renderPanel([
      { id: 'TA0001', name: 'Initial Access', kind: 'TACTIC', tacticId: 'TA0001', alerts: 5 },
      { id: 'T1078', name: 'Valid Accounts', kind: 'TECHNIQUE', tacticId: 'TA0001', alerts: 5 },
      { id: 'TA0004', name: 'Privilege Escalation', kind: 'TACTIC', tacticId: 'TA0004', alerts: 5 },
      { id: 'T1078', name: 'Valid Accounts', kind: 'TECHNIQUE', tacticId: 'TA0004', alerts: 5 },
    ]);
    expect(await screen.findAllByRole('checkbox', { name: /T1078/ })).toHaveLength(2);
  });
});
