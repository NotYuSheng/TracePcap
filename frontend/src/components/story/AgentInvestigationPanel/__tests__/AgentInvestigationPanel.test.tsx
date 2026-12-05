import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it } from 'vitest';
import { AgentInvestigationPanel } from '../AgentInvestigationPanel';

describe('AgentInvestigationPanel (#622)', () => {
  it('shows each hypothesis with what the agent concluded, and its lookups', async () => {
    render(
      <AgentInvestigationPanel
        stopped="time"
        hypotheses={[
          { hypothesis: '10.0.0.5 scans the LAN', status: 'SUPPORTED', confidence: 'HIGH', evidence: '3 peers on 445' },
          { hypothesis: 'It beacons', status: 'REFUTED', confidence: 'MEDIUM', evidence: null },
          { hypothesis: 'Data left the network', status: 'OPEN', confidence: 'LOW', evidence: null },
        ]}
        steps={[
          { tool: 'get_host', label: 'Host', arguments: '{"ip":"10.0.0.5"}', status: 'DONE', summary: '3 peers', ms: 1200 },
        ]}
      />
    );
    expect(screen.getByText('10.0.0.5 scans the LAN')).toBeInTheDocument();
    expect(screen.getByText('Supported')).toBeInTheDocument();
    expect(screen.getByText('Ruled out')).toBeInTheDocument();
    expect(screen.getByText('Open')).toBeInTheDocument();
    expect(screen.getByText('3 peers on 445')).toBeInTheDocument();
    expect(screen.getByText(/ran out of time/)).toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: /Used 1 tool/ }));
    expect(screen.getByText('3 peers')).toBeInTheDocument();
  });
});
