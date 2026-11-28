import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { Story } from '@/types';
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

const renderBriefing = (story: Partial<Story>, onAsk = vi.fn()) =>
  render(
    <StoryBriefing
      story={{ ...base, ...story }}
      categories={null}
      head={<div>head</div>}
      coverage={<div>coverage</div>}
      onAsk={onAsk}
    />
  );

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
});
