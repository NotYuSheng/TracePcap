import { fireEvent, render, screen } from '@testing-library/react';
import { useOutletContext } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { StoryPage } from '../StoryPage';

vi.mock('react-router-dom', async importOriginal => ({
  ...(await importOriginal<typeof import('react-router-dom')>()),
  useOutletContext: vi.fn(),
}));
vi.mock('@/features/timeline/services/timelineService', () => ({
  timelineService: { getTimelineData: vi.fn().mockResolvedValue([]) },
}));
vi.mock('@/features/story/services/storyService', () => ({
  storyService: {
    getInvestigationReport: vi.fn().mockResolvedValue({ goals: [], additional: [], unknowns: [], coverage: [] }),
  },
}));
vi.mock('@components/story/StoryBriefing', () => ({
  StoryBriefing: ({ head, onAsk }: { head: React.ReactNode; onAsk: (t: string) => void }) => (
    <div>
      narrative
      {head}
      <button type="button" onClick={() => onAsk('About "Ports": ')}>
        Ask about this section
      </button>
    </div>
  ),
}));
vi.mock('@components/story/StorySummary', () => ({ StorySummary: () => null }));
vi.mock('@components/story/StoryProgress/StoryProgress', () => ({
  StoryProgress: () => <div>generating</div>,
}));
vi.mock('@components/story/StoryInfoCard', () => ({
  StoryHowItWorks: () => null,
  StoryPromptSettings: () => null,
}));
vi.mock('@components/story/StoryChat', () => ({
  StoryChat: ({ draft }: { draft?: { text: string } | null }) => <div>chat {draft?.text}</div>,
}));
vi.mock('@/features/detectionRules/useNetworkContext', () => ({ useNetworkContext: () => [null, () => {}] }));
vi.mock('@components/story/AggregatesPanel', () => ({ AggregatesPanel: () => null }));
vi.mock('@components/story/FindingsPanel', () => ({ FindingsPanel: () => null }));
vi.mock('@components/story/InvestigationPanel', () => ({ InvestigationPanel: () => null }));
vi.mock('@components/timeline/TrafficTimeline', () => ({ TrafficTimeline: () => null }));

const storyState = (overrides: Record<string, unknown>) => ({
  story: null,
  generating: false,
  error: null,
  contextError: null,
  setContextError: vi.fn(),
  editablePrompt: '',
  setEditablePrompt: vi.fn(),
  elapsedSeconds: 0,
  llmTimeoutMs: 60_000,
  generateStory: vi.fn(),
  additionalContext: '',
  setAdditionalContext: vi.fn(),
  maxFindings: 10,
  setMaxFindings: vi.fn(),
  maxRiskMatrix: 10,
  setMaxRiskMatrix: vi.fn(),
  totalFindings: 0,
  totalRiskMatrix: 0,
  background: null,
  ...overrides,
});

const withStoryState = (overrides: Record<string, unknown>) =>
  vi.mocked(useOutletContext).mockReturnValue({
    fileId: 'file-1',
    storyState: storyState(overrides),
  });

describe('StoryPage', () => {
  it('survives a story arriving while the page is open', async () => {
    withStoryState({ generating: true });
    const { rerender } = render(<StoryPage />);
    expect(screen.getByText('generating')).toBeInTheDocument();

    withStoryState({ story: { id: 'story-1', narrative: [] } });
    rerender(<StoryPage />);

    expect(await screen.findByText('narrative')).toBeInTheDocument();
  });

  it("says which network's detection rules the story used (#925)", async () => {
    withStoryState({ story: { id: 's', narrative: [], networkId: 'n1', networkName: 'HQ' } });
    const { rerender } = render(<StoryPage />);
    expect(await screen.findByTestId('story-rules-scope')).toHaveTextContent("HQ's own");

    withStoryState({ story: { id: 's', narrative: [] } });
    rerender(<StoryPage />);
    expect(await screen.findByTestId('story-rules-scope')).toHaveTextContent('Uses the shared detection rules.');
  });

  it('says the story is on its way when it was asked for at upload', () => {
    withStoryState({ background: { status: 'WRITING' } });
    render(<StoryPage />);
    expect(screen.getByTestId('story-background')).toHaveTextContent('The story is being written');
  });

  it('explains a failed background story and offers to try again', () => {
    withStoryState({ background: { status: 'FAILED', error: 'LLM server is not responding' } });
    render(<StoryPage />);
    expect(screen.getByText(/couldn.t be written: LLM server is not responding/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Write the story/ })).toBeInTheDocument();
  });

  it('opens the chat from the round button, and from a section with that section quoted', async () => {
    withStoryState({ story: { id: 's', narrative: [] } });
    render(<StoryPage />);
    const panel = await screen.findByTestId('chat-panel');
    expect(panel).not.toBeVisible();

    fireEvent.click(screen.getByRole('button', { name: 'Ask about this capture' }));
    expect(panel).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: 'Close the chat' }));
    expect(panel).not.toBeVisible();

    fireEvent.click(screen.getByRole('button', { name: 'Ask about this section' }));
    expect(panel).toBeVisible();
    expect(panel).toHaveTextContent('About "Ports":');
  });
});
