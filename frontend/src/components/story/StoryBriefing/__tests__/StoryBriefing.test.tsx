import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { MemoryRouter } from 'react-router-dom';
import type { CategoryStatus, Finding, Story } from '@/types';
import { StoryBriefing } from '../StoryBriefing';
import { eventClock } from '../eventClock';

const base: Story = {
  id: 's',
  fileId: 'f',
  generatedAt: 0,
  narrative: [],
  highlights: [],
  timeline: [],
};

const renderBriefing = (
  story: Partial<Story>,
  onAsk = vi.fn(),
  extra: Partial<React.ComponentProps<typeof StoryBriefing>> = {}
) =>
  render(
    // The briefing links to other tabs (the ATT&CK tab, #1479), so it sits in a router as in the app.
    <MemoryRouter>
      <StoryBriefing
        story={{ ...base, ...story }}
        categories={null}
        head={<div>head</div>}
        checks={<div>checks</div>}
        onAsk={onAsk}
        {...extra}
      />
    </MemoryRouter>
  );

const finding = (over: Partial<Finding>): Finding => ({
  type: 'LONG_SESSION',
  severity: 'HIGH',
  title: 'Long Session: 10.0.0.9 → 10.0.0.1',
  summary: 'Lasted 20 h.',
  metrics: { durationMs: 75515543 },
  affectedIps: ['10.0.0.9', '10.0.0.1'],
  ...over,
});

const category = (key: string, axis: CategoryStatus['axis'], status: CategoryStatus['status']): CategoryStatus => ({
  key,
  axis,
  label: key,
  attackId: null,
  status,
  unchecked: false,
  reason: null,
  leads: [],
});

describe('StoryBriefing', () => {
  it('leads with the headline and gives each part its lede, key facts and severity', () => {
    renderBriefing({
      headline: 'One host exploited the F5 interface.',
      narrative: [
        { title: 'Summary', content: 'The long version.', type: 'summary', relatedData: { hosts: ['10.0.0.9'] } },
        {
          title: 'The exploit',
          lede: 'It was an exploit.',
          content: 'Detail.',
          type: 'detail',
          severity: 'critical',
          keyFacts: ['246 exploit alerts'],
          relatedData: {},
        },
      ],
    });
    expect(screen.getByRole('heading', { level: 1, name: 'One host exploited the F5 interface.' })).toBeInTheDocument();
    expect(screen.getByText('Critical')).toBeInTheDocument();
    const part = screen.getByRole('region', { name: 'The exploit' });
    expect(within(part).getByText('It was an exploit.')).toBeInTheDocument();
    expect(within(part).getByText('246 exploit alerts')).toBeInTheDocument();
    expect(screen.getByText('10.0.0.9')).toBeInTheDocument();
    // The outline lists every part, the critical one marked.
    const outline = screen.getByRole('navigation', { name: 'Story sections' });
    expect(within(outline).getByRole('button', { name: 'The exploit' }).querySelector('.briefing-dot-critical')).not.toBeNull();
  });

  it('reads a story written before headlines: the summary still leads', () => {
    renderBriefing({ narrative: [{ title: 'Summary', content: 'A quiet office capture.', type: 'summary', relatedData: {} }] });
    expect(screen.getByRole('heading', { level: 1, name: 'What this capture shows' })).toBeInTheDocument();
    expect(screen.getByText('A quiet office capture.')).toBeInTheDocument();
  });

  it('shows event times on the viewer\'s clock, in order, with the date when they span days', () => {
    const begins = new Date(2020, 6, 7, 18, 26).getTime();
    const stops = new Date(2020, 6, 8, 4, 3).getTime();
    renderBriefing({
      timeline: [
        { timestamp: stops, title: 'Stops', description: '', type: 'normal', relatedData: {} },
        { timestamp: begins, title: 'Begins', description: '', type: 'critical', relatedData: {} },
      ],
    });
    const times = screen.getAllByRole('listitem').map(li => li.querySelector('time')?.textContent);
    expect(times).toEqual([eventClock(begins, true), eventClock(stops, true)]);
    expect(times[0]).toContain('7 Jul');
    expect(screen.getByText(/Your local time/)).toBeInTheDocument();
  });

  it('shows no time for an event the story gave none, never 1970, and keeps the given order', () => {
    renderBriefing({
      timeline: [
        { timestamp: null, title: 'Second', description: '', type: 'normal', relatedData: {} },
        { timestamp: Date.UTC(2009, 4, 4, 15, 34), title: 'First', description: '', type: 'normal', relatedData: {} },
      ],
    });
    const items = screen.getAllByRole('listitem');
    expect(items[0]).toHaveTextContent('Second');
    expect(items[0].querySelector('time')).toBeNull();
    expect(items[1].querySelector('time')).toHaveTextContent(eventClock(Date.UTC(2009, 4, 4, 15, 34), false));
  });

  it("puts the investigation's verdicts in place of the narrative's alternatives, and only those", () => {
    renderBriefing({
      narrative: [
        { title: 'Alternatives Considered', content: 'Retold.', type: 'detail', relatedData: {} },
        { title: 'Traffic to alternative ports', content: 'Kept.', type: 'detail', relatedData: {} },
      ],
      agentHypotheses: [{ hypothesis: 'It is C2', status: 'REFUTED', confidence: 'HIGH', evidence: 'Sessions are idle.' }],
    });
    expect(screen.queryByText('Retold.')).toBeNull();
    expect(screen.getByText('Kept.')).toBeInTheDocument();
    const tested = screen.getByRole('region', { name: 'What was tested' });
    expect(within(tested).getByText('Ruled out')).toBeInTheDocument();
    expect(within(tested).getByText('It is C2')).toBeInTheDocument();
  });

  it('asks the chat about a section', () => {
    const onAsk = vi.fn();
    renderBriefing(
      { narrative: [{ title: 'Ports', content: 'Odd ports.', type: 'detail', relatedData: {} }] },
      onAsk
    );
    const part = screen.getByRole('region', { name: 'Ports' });
    fireEvent.click(within(part).getByRole('button', { name: /Ask about this section/ }));
    expect(onAsk).toHaveBeenCalledWith('About "Ports": ');
  });

  it('puts each finding under the part that talks about it, and lists every finding at the end', () => {
    renderBriefing({
      narrative: [
        { title: 'Long sessions are idle keep-alives', content: 'They idle.', type: 'detail', relatedData: { hosts: ['10.0.0.9'] } },
        { title: 'Ports', content: 'Port 54270 is a stray probe.', type: 'detail', relatedData: {} },
      ],
      findings: [
        finding({}),
        finding({ type: 'PORT_PROTOCOL_MISMATCH', title: 'Port Mismatch: HTTP on port 54270', affectedIps: ['10.0.0.1'] }),
        finding({ type: 'BEACON', severity: 'LOW', title: 'Beacon: 10.0.0.5', affectedIps: ['10.0.0.5'] }),
      ],
    });
    const sessions = screen.getByRole('region', { name: 'Long sessions are idle keep-alives' });
    expect(within(sessions).getByText('Long Session: 10.0.0.9 → 10.0.0.1')).toBeInTheDocument();
    expect(within(sessions).queryByText(/Port Mismatch/)).toBeNull();
    const ports = screen.getByRole('region', { name: 'Ports' });
    expect(within(ports).getByText('Port Mismatch: HTTP on port 54270')).toBeInTheDocument();
    // A row opens to its summary.
    fireEvent.click(within(sessions).getByRole('button', { name: /Long Session/ }));
    expect(within(sessions).getByText('Lasted 20 h.')).toBeInTheDocument();

    const every = screen.getByRole('region', { name: 'Every finding' });
    expect(within(every).getAllByRole('listitem')).toHaveLength(3);
    expect(within(every).getByText(/in “Ports”/)).toBeInTheDocument();
    fireEvent.click(within(every).getByRole('button', { name: /Not in the story/ }));
    expect(within(every).getAllByRole('listitem')).toHaveLength(1);
    expect(within(every).getByText('Beacon: 10.0.0.5')).toBeInTheDocument();
  });

  it('counts checks the same everywhere, leaving out the capture context', () => {
    const categories = [
      category('vantage', 'CONTEXT', 'OPEN'),
      category('c2', 'ACTIVITY', 'OPEN'),
      category('exfil', 'ACTIVITY', 'ANSWERED'),
      category('dns', 'ENTITY', 'NOT_OBSERVABLE'),
    ];
    renderBriefing({ narrative: [{ title: 'Summary', content: 'x', type: 'summary', relatedData: {} }] }, vi.fn(), { categories });
    const outline = screen.getByRole('navigation', { name: 'Story sections' });
    expect(within(outline).getByText(/1 of 3 checks still open/)).toBeInTheDocument();
    const verdict = screen.getByRole('region', { name: 'Verdict' });
    expect(within(verdict).getByText('3 checks')).toBeInTheDocument();
    const open = screen.getByRole('region', { name: "What's open" });
    expect(within(open).getByText('1 of 3 checks have no answer yet.')).toBeInTheDocument();
    expect(within(open).getByText('checks')).toBeInTheDocument();
  });

  it('pins the numbered events on the traffic strip', () => {
    const t0 = new Date(2020, 6, 7, 18, 0).getTime();
    renderBriefing(
      {
        timeline: [
          { timestamp: t0 + 20 * 60_000, title: 'Begins', description: '', type: 'critical', relatedData: {} },
          { timestamp: t0 + 50 * 60_000, title: 'Stops', description: '', type: 'normal', relatedData: {} },
        ],
      },
      vi.fn(),
      {
        traffic: [0, 1, 2, 3].map(i => ({ timestamp: t0 + i * 15 * 60_000, packetCount: i * 10, bytes: 0, protocols: {} })),
      }
    );
    const part = screen.getByRole('region', { name: 'What happened' });
    expect(within(part).getByRole('img', { name: /Packets over time/ })).toBeInTheDocument();
    expect(part.querySelectorAll('.briefing-pin')).toHaveLength(2);
    expect(within(part).getAllByRole('listitem')[0]).toHaveTextContent(/^1/);
  });

  it('opens a tested explanation to its evidence, and lists every lookup', () => {
    renderBriefing({
      agentHypotheses: [{ hypothesis: 'It is C2', status: 'REFUTED', confidence: 'HIGH', evidence: 'Sessions are idle.' }],
      agentSteps: [{ tool: 'host', label: 'Looked up a host', arguments: '{"ip":"10.0.0.9"}', status: 'DONE', summary: 'A server', ms: 10 }],
    });
    const tested = screen.getByRole('region', { name: 'What was tested' });
    expect(within(tested).getByText(/1 explanation against the capture: 0 held, 1 was ruled out/)).toBeInTheDocument();
    const row = within(tested).getByRole('button', { name: /It is C2/ });
    expect(row).toHaveAttribute('aria-expanded', 'false');
    fireEvent.click(row);
    expect(row).toHaveAttribute('aria-expanded', 'true');
    fireEvent.click(within(tested).getByRole('button', { name: /See each of the 1 lookup/ }));
    expect(within(tested).getByText('Looked up a host')).toBeInTheDocument();
    expect(within(tested).getByText('A server')).toBeInTheDocument();
  });

  it('shows the traffic make-up as a part', () => {
    renderBriefing({
      aggregates: {
        coverage: { totalConversations: 200, shownConversations: 50, totalPackets: 4000, shownPackets: 1000, bytesCoveragePct: 90 },
        topExternalAsns: [{ asn: 'AS4766', org: 'Korea Telecom', country: 'KR', bytes: 2048, pct: 99.9, flowCount: 382 }],
        protocolRiskMatrix: [{ protocol: 'HTTP', total: 190, atRisk: 148 }],
        tlsAnomalySummary: { selfSigned: 0, expired: 0, unknownCa: 0, total: 0 },
        unknownAppPct: 0.8,
        beaconCandidates: [],
      },
    });
    const part = screen.getByRole('region', { name: 'Traffic make-up' });
    expect(within(part).getByText('Korea Telecom')).toBeInTheDocument();
    expect(within(part).getByText('148 of 190')).toBeInTheDocument();
    expect(within(part).getByText('74.0% at risk')).toBeInTheDocument();
    expect(within(part).getByText('No TLS')).toBeInTheDocument();
  });

  it('places pins in time order even when the list keeps the story order', () => {
    const t0 = new Date(2020, 6, 7, 18, 0).getTime();
    renderBriefing(
      {
        timeline: [
          { timestamp: t0 + 50 * 60_000, title: 'Late', description: '', type: 'normal', relatedData: {} },
          { timestamp: null, title: 'Untimed', description: '', type: 'normal', relatedData: {} },
          { timestamp: t0 + 10 * 60_000, title: 'Early', description: '', type: 'normal', relatedData: {} },
        ],
      },
      vi.fn(),
      { traffic: [0, 1, 2, 3].map(i => ({ timestamp: t0 + i * 15 * 60_000, packetCount: 5, bytes: 0, protocols: {} })) }
    );
    const pins = [...document.querySelectorAll<HTMLElement>('.briefing-pin')];
    const at = (n: string) => parseFloat(pins.find(p => p.textContent === n)!.style.left);
    expect(at('3')).toBeLessThan(at('1'));
  });

  it("says why the investigation stopped without opening the lookups, and leaves out an empty What's open", () => {
    renderBriefing(
      {
        agentHypotheses: [{ hypothesis: 'It is C2', status: 'OPEN', confidence: 'LOW', evidence: null }],
        agentSteps: [],
        agentStopped: 'time',
      },
      vi.fn(),
      { checks: undefined }
    );
    expect(screen.getByText(/ran out of time/)).toBeInTheDocument();
    expect(screen.queryByRole('region', { name: "What's open" })).toBeNull();
  });
});
