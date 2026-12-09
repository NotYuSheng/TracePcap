import { render, screen, within, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { MemoryRouter, Route, Routes } from 'react-router-dom'
import { describe, expect, it } from 'vitest'
import { server } from '@/test/msw'
import type { CategoryStatus } from '@/types'
import { AttackPage } from '@pages/Attack/AttackPage'
import { AttackOverviewCard } from '../AttackOverviewCard'
import { AttackTags } from '../AttackSourceBadge'
import { tacticState } from '@/features/attack/tacticState'

function tactic(id: string, key: string, label: string, over: Partial<CategoryStatus> = {}): CategoryStatus {
  return { key, axis: 'ACTIVITY', label, attackId: id, status: 'OPEN', unchecked: true, reason: 'no check covers this yet', leads: [], techniques: [], ...over }
}

const C2 = tactic('TA0011', 'command-and-control', 'Command and Control', {
  status: 'ANSWERED', unchecked: false, reason: null,
  techniques: [
    { tacticId: 'TA0011', techniqueId: 'T1571', techniqueName: 'Non-Standard Port', source: 'CHECK', basis: 'c2: port 12132', count: 1, evidence: '141.98.10.79 — C2 for STRRAT', signatures: [] },
    { tacticId: 'TA0011', techniqueId: null, techniqueName: null, source: 'RULE_CLASS', basis: 'command-and-control', count: 102, evidence: '102 alerts: ET MALWARE STRRAT CnC Checkin', signatures: ['ET MALWARE STRRAT CnC Checkin'] },
  ],
  leads: [{ label: 'IDS alerts tagged with it', shows: '102 alerts from 1 rule', query: 'suricataAlerts=ET%20MALWARE%20STRRAT%20CnC%20Checkin' }],
})
const DISCOVERY = tactic('TA0007', 'discovery', 'Discovery', {
  reason: 'no check covers this yet, but 2 IDS alerts here are tagged with it',
  techniques: [{ tacticId: 'TA0007', techniqueId: 'T1614', techniqueName: 'System Location Discovery', source: 'RULE', basis: 'rule metadata', count: 2, evidence: '2 alerts: ET INFO External IP Lookup ip-api.com', signatures: ['ET INFO External IP Lookup ip-api.com'] }],
  leads: [{ label: 'IDS alerts tagged with it', shows: '2 alerts from 1 rule', query: 'suricataAlerts=ET%20INFO%20External%20IP%20Lookup%20ip-api.com' }],
})
const RECON = tactic('TA0043', 'reconnaissance', 'Reconnaissance')
const PERSIST = tactic('TA0003', 'persistence', 'Persistence', { status: 'NOT_OBSERVABLE', unchecked: false, reason: 'happens on the host' })

const FLOW = { hosts: [{ ip: '10.7.10.47', tactics: ['TA0007', 'TA0011'], steps: [
  { first: '2024-07-30T14:03:40Z', last: '2024-07-30T14:03:41Z', tacticId: 'TA0007', tacticName: 'Discovery', techniqueId: 'T1614', techniqueName: 'System Location Discovery', source: 'RULE', basis: 'rule metadata', what: 'ET INFO External IP Lookup ip-api.com', peer: '208.95.112.1', count: 2 },
  { first: '2024-07-30T14:03:52Z', last: '2024-07-30T15:41:05Z', tacticId: 'TA0011', tacticName: 'Command and Control', techniqueId: null, techniqueName: null, source: 'RULE_CLASS', basis: 'command-and-control', what: 'ET MALWARE STRRAT CnC Checkin', peer: '141.98.10.79', count: 102 },
] }] }

function renderPage(attackFlow: unknown = FLOW) {
  server.use(
    http.get('*/files/f1/investigation', () => HttpResponse.json({ goals: [], additional: [], unknowns: [], coverage: [], categories: [RECON, DISCOVERY, PERSIST, C2], attackFlow })),
  )
  return render(
    <MemoryRouter initialEntries={['/analysis/f1/attack']}>
      <Routes>
        <Route path="/analysis/:fileId/attack" element={<AttackPage />} />
      </Routes>
    </MemoryRouter>
  )
}

describe('ATT&CK tab (#1478)', () => {
  it('shows every tactic with its status and technique chips', async () => {
    renderPage()
    const strip = await screen.findByTestId('attack-strip')
    expect(within(strip).getByRole('button', { name: 'Command and Control, Answered' })).toHaveTextContent('T1571')
    expect(within(strip).getByRole('button', { name: 'Discovery, Open' })).toHaveTextContent('T1614')
    // Open with nothing to look at reads as no check yet.
    expect(within(strip).getByRole('button', { name: 'Reconnaissance, No check yet' })).toBeInTheDocument()
    expect(within(strip).getByRole('button', { name: 'Persistence, Not observable' })).toBeInTheDocument()
    expect(screen.getByTestId('attack-page')).toHaveTextContent('1 answered · 1 open · 1 no check yet · 1 not observable')
  })

  it("opens a tactic's techniques, where each tag came from, and where to look", async () => {
    renderPage()
    await userEvent.click(await screen.findByRole('button', { name: 'Command and Control, Answered' }))
    const drawer = await screen.findByTestId('attack-tactic-drawer')
    expect(drawer).toHaveTextContent('Non-Standard Port')
    expect(within(drawer).getByText('TracePcap check: c2')).toBeInTheDocument()
    expect(within(drawer).getByText('Rule class, tactic only')).toBeInTheDocument()
    expect(within(drawer).getByRole('link', { name: 'IDS alerts tagged with it' }))
      .toHaveAttribute('href', '/analysis/f1/conversations?suricataAlerts=ET%20MALWARE%20STRRAT%20CnC%20Checkin')
    expect(drawer).toHaveTextContent('10.7.10.47')
  })

  it("draws a host's attack flow, earliest first", async () => {
    renderPage()
    const flow = await screen.findByTestId('attack-flow')
    await waitFor(() => expect(within(flow).getAllByRole('listitem')).toHaveLength(2))
    const [first, second] = within(flow).getAllByRole('listitem')
    expect(first).toHaveTextContent('TA0007 Discovery')
    expect(first).toHaveTextContent('with 208.95.112.1')
    expect(second).toHaveTextContent('102×')
  })
})

describe('ATT&CK tab without a flow', () => {
  it("says the flow couldn't be read rather than that no host took part", async () => {
    renderPage(null)
    expect(await screen.findByTestId('attack-flow-missing')).toHaveTextContent("Couldn't read the attack flow")
    expect(screen.queryByText(/No host took part/)).not.toBeInTheDocument()
  })
})

describe('ATT&CK pieces', () => {
  it('the Overview card counts the tactics and lists the answered techniques', () => {
    render(<MemoryRouter><AttackOverviewCard fileId="f1" categories={[RECON, DISCOVERY, C2]} /></MemoryRouter>)
    const card = screen.getByTestId('attack-overview-card')
    expect(card).toHaveTextContent('1 answered · 1 open · 1 no check yet')
    expect(card).toHaveTextContent('Command and Control · T1571')
    expect(screen.getByRole('link', { name: 'Open the ATT&CK tab' })).toHaveAttribute('href', '/analysis/f1/attack')
  })

  it("an alert's tags say where they came from", () => {
    render(<AttackTags tags={[{ tacticId: 'TA0043', tacticName: 'Reconnaissance', techniqueId: null, techniqueName: null, source: 'RULE_CLASS', basis: 'network-scan' }]} />)
    expect(screen.getByTestId('attack-tags')).toHaveTextContent('TA0043 Reconnaissance')
    expect(screen.getByText('Rule class, tactic only')).toBeInTheDocument()
  })

  it('a tactic open with a lead is open, not "no check yet"', () => {
    expect(tacticState(DISCOVERY)).toBe('OPEN')
    expect(tacticState(RECON)).toBe('UNCHECKED')
  })
})

describe('ATT&CK filter and export (#1480)', () => {
  it("a tactic tagged by alerts links to its conversations, filtered by ATT&CK", async () => {
    renderPage()
    await userEvent.click(await screen.findByRole('button', { name: 'Discovery, Open' }))
    const drawer = await screen.findByTestId('attack-tactic-drawer')
    expect(within(drawer).getByRole('link', { name: 'Show its conversations' }))
      .toHaveAttribute('href', '/analysis/f1/conversations?attack=TA0007')
  })

  it('the tab offers the Navigator layer', async () => {
    renderPage()
    expect(await screen.findByRole('button', { name: /Navigator layer/ })).toBeEnabled()
  })
})

describe("an analyst's ATT&CK calls (#1481)", () => {
  it('dismisses a tag with a reason, as an attack-technique-dismissed override', async () => {
    let put: { key: string; body: unknown } | null = null
    server.use(http.put('*/files/f1/adjudications/attack-technique-dismissed/:key/override', async ({ request, params }) => {
      put = { key: String(params.key), body: await request.json() }
      return HttpResponse.json({ label: 'DISMISSED' })
    }))
    renderPage()
    await userEvent.click(await screen.findByRole('button', { name: 'Command and Control, Answered' }))
    const drawer = await screen.findByTestId('attack-tactic-drawer')
    await userEvent.click(within(drawer).getAllByRole('button', { name: 'I disagree' })[0])
    // The drawer turns into the form, Save in its footer.
    await userEvent.type(await screen.findByLabelText("Why isn't it right here?"), 'the vendor uses that port')
    await userEvent.click(screen.getByRole('button', { name: 'Dismiss it' }))
    await waitFor(() => expect(put).not.toBeNull())
    expect(put!.key).toBe('TA0011:T1571')
    expect(put!.body).toEqual({ label: 'DISMISSED', rationale: 'the vendor uses that port' })
  })

  it('adds a technique with its name and reason', async () => {
    let put: { key: string; body: unknown } | null = null
    server.use(http.put('*/files/f1/adjudications/attack-technique-added/:key/override', async ({ request, params }) => {
      put = { key: String(params.key), body: await request.json() }
      return HttpResponse.json({ label: 'x' })
    }))
    renderPage()
    await userEvent.click(await screen.findByRole('button', { name: 'Discovery, Open' }))
    const drawer = await screen.findByTestId('attack-tactic-drawer')
    await userEvent.click(within(drawer).getByRole('button', { name: 'Add a technique' }))
    await userEvent.type(await screen.findByLabelText(/Technique id/), 't1016')
    await userEvent.type(screen.getByLabelText('Its name'), 'System Network Configuration Discovery')
    await userEvent.type(screen.getByLabelText(/what in this capture shows it/), 'ipconfig output over SMB')
    await userEvent.click(screen.getByRole('button', { name: 'Add it' }))
    await waitFor(() => expect(put).not.toBeNull())
    expect(put!.key).toBe('TA0007:T1016')
    expect(put!.body).toEqual({ label: 'System Network Configuration Discovery', rationale: 'ipconfig output over SMB' })
  })

  it("removes an analyst's own addition", async () => {
    let deleted: string | null = null
    const added = { tacticId: 'TA0007', techniqueId: 'T1016', techniqueName: 'System Network Configuration Discovery',
      source: 'ANALYST' as const, basis: 'alice', count: 1, evidence: 'ipconfig over SMB', signatures: [] }
    server.use(
      http.get('*/files/f1/investigation', () => HttpResponse.json({ goals: [], additional: [], unknowns: [], coverage: [],
        categories: [{ ...DISCOVERY, techniques: [added, ...(DISCOVERY.techniques ?? [])] }], attackFlow: FLOW })),
      http.delete('*/files/f1/adjudications/attack-technique-added/:key/override', ({ params }) => {
        deleted = String(params.key)
        return new HttpResponse(null, { status: 204 })
      }),
    )
    render(
      <MemoryRouter initialEntries={['/analysis/f1/attack']}>
        <Routes><Route path="/analysis/:fileId/attack" element={<AttackPage />} /></Routes>
      </MemoryRouter>
    )
    await userEvent.click(await screen.findByRole('button', { name: /^Discovery,/ }))
    const drawer = await screen.findByTestId('attack-tactic-drawer')
    expect(within(drawer).getByText('Added by alice')).toBeInTheDocument()
    await userEvent.click(within(drawer).getByRole('button', { name: 'Remove' }))
    await waitFor(() => expect(deleted).toBe('TA0007:T1016'))
  })

  it('shows a dismissed tag with an undo that clears the dismissal', async () => {
    let deleted: string | null = null
    server.use(
      http.get('*/files/f1/investigation', () => HttpResponse.json({ goals: [], additional: [], unknowns: [], coverage: [],
        categories: [{ ...RECON, dismissed: [{ tacticId: 'TA0043', techniqueId: null, reason: 'our own scanner', actor: 'alice' }] }],
        attackFlow: FLOW })),
      http.delete('*/files/f1/adjudications/attack-technique-dismissed/:key/override', ({ params }) => {
        deleted = String(params.key)
        return new HttpResponse(null, { status: 204 })
      }),
    )
    render(
      <MemoryRouter initialEntries={['/analysis/f1/attack']}>
        <Routes><Route path="/analysis/:fileId/attack" element={<AttackPage />} /></Routes>
      </MemoryRouter>
    )
    await userEvent.click(await screen.findByRole('button', { name: /^Reconnaissance,/ }))
    const dismissed = await screen.findByTestId('attack-dismissed')
    expect(dismissed).toHaveTextContent('our own scanner (alice)')
    await userEvent.click(within(dismissed).getByRole('button', { name: 'Undo' }))
    await waitFor(() => expect(deleted).toBe('TA0043:-'))
  })

  it("says so when the analyst can't change answers", async () => {
    server.use(http.put('*/files/f1/adjudications/attack-technique-dismissed/:key/override', () => new HttpResponse(null, { status: 403 })))
    renderPage()
    await userEvent.click(await screen.findByRole('button', { name: 'Command and Control, Answered' }))
    const drawer = await screen.findByTestId('attack-tactic-drawer')
    await userEvent.click(within(drawer).getAllByRole('button', { name: 'I disagree' })[0])
    await userEvent.type(await screen.findByLabelText("Why isn't it right here?"), 'x')
    await userEvent.click(screen.getByRole('button', { name: 'Dismiss it' }))
    expect(await screen.findByText(/permission/)).toBeInTheDocument()
  })
})
