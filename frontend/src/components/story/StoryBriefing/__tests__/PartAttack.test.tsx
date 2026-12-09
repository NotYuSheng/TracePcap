import { render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { describe, expect, it } from 'vitest'
import type { CategoryStatus } from '@/types'
import { PartAttack, StoryAttackLine } from '../PartAttack'

const C2: CategoryStatus = {
  key: 'command-and-control', axis: 'ACTIVITY', label: 'Command and Control', attackId: 'TA0011', status: 'ANSWERED',
  unchecked: false, reason: null, leads: [],
  techniques: [
    { tacticId: 'TA0011', techniqueId: 'T1571', techniqueName: 'Non-Standard Port', source: 'CHECK', basis: 'c2: port 12132', count: 1, evidence: '141.98.10.79 — C2 for STRRAT', signatures: [] },
    { tacticId: 'TA0011', techniqueId: null, techniqueName: null, source: 'RULE_CLASS', basis: 'command-and-control', count: 102, evidence: '102 alerts: ET MALWARE STRRAT CnC Checkin', signatures: [] },
  ],
}
const DISCOVERY: CategoryStatus = {
  key: 'discovery', axis: 'ACTIVITY', label: 'Discovery', attackId: 'TA0007', status: 'OPEN', unchecked: true,
  reason: 'no check covers this yet, but 2 IDS alerts here are tagged with it', leads: [],
  techniques: [{ tacticId: 'TA0007', techniqueId: 'T1614', techniqueName: 'System Location Discovery', source: 'RULE', basis: 'rule metadata', count: 2, evidence: '2 alerts: ET INFO External IP Lookup ip-api.com', signatures: [] }],
}

const renderPart = (ids: string[] | null) =>
  render(<MemoryRouter><PartAttack ids={ids} fileId="f1" categories={[DISCOVERY, C2]} /></MemoryRouter>)

describe("a story part's ATT&CK tags (#1479)", () => {
  it('names each cited id, links it to the ATT&CK tab, and shows the evidence with its source', () => {
    renderPart(['TA0011', 'T1571'])
    const part = screen.getByTestId('part-attack')
    expect(within(part).getByRole('link', { name: 'TA0011 Command and Control' })).toHaveAttribute('href', '/analysis/f1/attack')
    expect(within(part).getByRole('link', { name: 'T1571 Non-Standard Port' })).toBeInTheDocument()
    expect(part).toHaveTextContent('141.98.10.79 — C2 for STRRAT')
    expect(within(part).getByText('TracePcap check: c2')).toBeInTheDocument()
    // The tactic's technique is cited, so its tactic-only evidence isn't repeated.
    expect(part).not.toHaveTextContent('102 alerts')
  })

  it('a cited tactic with no technique cited shows its tactic-only evidence', () => {
    renderPart(['TA0011'])
    expect(screen.getByTestId('part-attack')).toHaveTextContent('102 alerts: ET MALWARE STRRAT CnC Checkin')
  })

  it('shows nothing for a part with no ids, or ids the capture has no tags for', () => {
    const { container } = renderPart(null)
    expect(container).toBeEmptyDOMElement()
    renderPart(['TA0040'])
    expect(screen.queryByTestId('part-attack')).not.toBeInTheDocument()
  })

  it("the story's line counts the tactics and links to the tab", () => {
    render(<MemoryRouter><StoryAttackLine fileId="f1" categories={[DISCOVERY, C2]} /></MemoryRouter>)
    const line = screen.getByTestId('story-attack-line')
    expect(line).toHaveTextContent('1 answered · 1 open')
    expect(within(line).getByRole('link', { name: 'Open the ATT&CK tab' })).toHaveAttribute('href', '/analysis/f1/attack')
  })

  it("doesn't chip a technique the capture's tags no longer hold", () => {
    renderPart(['TA0011', 'T1486'])
    const part = screen.getByTestId('part-attack')
    expect(within(part).queryByRole('link', { name: /T1486/ })).not.toBeInTheDocument()
    expect(within(part).getByRole('link', { name: 'TA0011 Command and Control' })).toBeInTheDocument()
  })

  it('shows a technique filed under two tactics once', () => {
    const twice = { ...DISCOVERY, techniques: [...(DISCOVERY.techniques ?? []), { ...C2.techniques![0] }] }
    render(<MemoryRouter><PartAttack ids={['T1571']} fileId="f1" categories={[twice, C2]} /></MemoryRouter>)
    expect(screen.getAllByText('141.98.10.79 — C2 for STRRAT')).toHaveLength(1)
  })
})
