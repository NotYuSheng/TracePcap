import { render, screen, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { http, HttpResponse } from 'msw';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import { server } from '@/test/msw';
import type { NetworkSnapshot } from '@/features/monitor/types/monitor.types';
import { describeEvent } from '@/features/monitor/utils/describeChange';
import type { ChangeEvent } from '@/features/monitor/types/monitor.types';
import { AttackDriftPanel } from '../AttackDriftPanel';

const snap = (id: string, order: number, fileName: string) =>
  ({ id, networkId: 'n1', fileId: `f-${id}`, fileName, snapshotOrder: order, startTime: null }) as unknown as NetworkSnapshot;

describe('AttackDriftPanel (#1482)', () => {
  it('shows each tactic across the snapshots, marks a technique new to the network, and lists a cell', async () => {
    server.use(
      http.get('*/monitor/networks/n1/attack-techniques', () =>
        HttpResponse.json([
          { snapshotId: 's1', snapshotOrder: 0, state: 'READ', techniques: [] },
          {
            snapshotId: 's2', snapshotOrder: 1, state: 'READ',
            techniques: [{ techniqueId: 'T1219', techniqueName: 'Remote Access Software', tacticIds: ['TA0011'], firstSeen: true }],
          },
        ])
      )
    );
    render(
      <MemoryRouter>
        <AttackDriftPanel networkId="n1" snapshots={[snap('s1', 0, 'week1.pcap'), snap('s2', 1, 'week2.pcap')]} />
      </MemoryRouter>
    );
    const cell = await screen.findByRole('button', { name: /Command and Control, #2: 1 technique, new to the network/ });
    await userEvent.click(cell);
    const detail = screen.getByTestId('attack-drift-detail');
    expect(within(detail).getByText('Remote Access Software')).toBeInTheDocument();
    expect(within(detail).getByText('New to the network')).toBeInTheDocument();
    expect(within(detail).getByRole('link', { name: 'Open its ATT&CK tab' })).toHaveAttribute('href', '/analysis/f-s2/attack');
  });

  it('shows that the captures are being read, then the grid once they are', async () => {
    let calls = 0;
    server.use(
      http.get('*/monitor/networks/n1/attack-techniques', () => {
        calls += 1;
        return HttpResponse.json(
          calls === 1
            ? [{ snapshotId: 's1', snapshotOrder: 0, state: 'PENDING', techniques: [] }]
            : [{
                snapshotId: 's1', snapshotOrder: 0, state: 'READ',
                techniques: [{ techniqueId: 'T1105', techniqueName: 'Ingress Tool Transfer', tacticIds: ['TA0011'], firstSeen: true }],
              }]
        );
      })
    );
    render(
      <MemoryRouter>
        <AttackDriftPanel networkId="n1" snapshots={[snap('s1', 0, 'week1.pcap')]} />
      </MemoryRouter>
    );
    expect(await screen.findByText(/Reading the captures/)).toBeInTheDocument();
    expect(await screen.findByRole('button', { name: /Command and Control, #1: 1 technique$/ }, { timeout: 5000 })).toBeInTheDocument();
  });

  it('says so when no capture shows a technique', async () => {
    server.use(http.get('*/monitor/networks/n1/attack-techniques', () => HttpResponse.json([])));
    render(
      <MemoryRouter>
        <AttackDriftPanel networkId="n1" snapshots={[]} />
      </MemoryRouter>
    );
    expect(await screen.findByTestId('attack-drift-empty')).toBeInTheDocument();
  });

  it('describes the change event', () => {
    const e = {
      changeType: 'ATTACK_TECHNIQUE_NEW', entityKey: 'T1219',
      newValue: { techniqueName: 'Remote Access Software', tacticNames: ['Command and Control'] }, oldValue: null,
    } as unknown as ChangeEvent;
    expect(describeEvent(e)).toBe('New ATT&CK technique on this network: T1219 Remote Access Software (Command and Control)');
  });
});
