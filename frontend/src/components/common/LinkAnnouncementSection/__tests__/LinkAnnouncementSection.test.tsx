import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { server } from '@/test/msw'
import { LinkAnnouncementSection } from '../LinkAnnouncementSection'

const coreSwitch = {
  protocol: 'CDP', matchedBy: 'management-address', mac: '00:1b:54:aa:00:02',
  systemName: 'core-sw1.office.example', description: null, platform: 'cisco C9300-24P',
  software: 'Cisco IOS XE Software, Version 17.09.04a', portId: 'GigabitEthernet1/0/24',
  portDescription: null, managementAddresses: ['10.20.0.2'], nativeVlan: 10,
  capabilities: ['bridge', 'router'], firstSeen: '2025-11-24T16:00:00', lastSeen: '2025-11-24T16:09:30',
  seenCount: 20,
}

describe('LinkAnnouncementSection (#1459)', () => {
  it('shows what a switch announced: its name, model, software, port, VLAN and what it is', async () => {
    server.use(http.get('*/files/f1/hosts/10.20.0.2/link-announcements', () => HttpResponse.json([coreSwitch])))
    render(<LinkAnnouncementSection fileId="f1" ip="10.20.0.2" />)
    const section = await screen.findByTestId('host-link-announcements')
    expect(section).toHaveTextContent('core-sw1.office.example')
    expect(section).toHaveTextContent('cisco C9300-24P')
    expect(section).toHaveTextContent('Version 17.09.04a')
    expect(section).toHaveTextContent('GigabitEthernet1/0/24')
    expect(section).toHaveTextContent('Native VLAN10')
    expect(within(section).getByText('Switch')).toBeInTheDocument()
    expect(within(section).getByText('Router')).toBeInTheDocument()
    expect(section).toHaveTextContent('20 times')
    // Matched by the address it gave: no caveat.
    expect(section).not.toHaveTextContent('matched to this host by the MAC')
  })

  it('says when the match was by MAC, which can miss', async () => {
    server.use(
      http.get('*/files/f1/hosts/10.20.0.7/link-announcements', () =>
        HttpResponse.json([{ ...coreSwitch, protocol: 'LLDP', matchedBy: 'mac', systemName: 'edge-sw7', managementAddresses: [] }])
      )
    )
    render(<LinkAnnouncementSection fileId="f1" ip="10.20.0.7" />)
    expect(await screen.findByTestId('host-link-announcements')).toHaveTextContent('matched to this host by the MAC')
  })

  it('explains itself behind the info button', async () => {
    server.use(http.get('*/files/f1/hosts/10.20.0.2/link-announcements', () => HttpResponse.json([coreSwitch])))
    render(<LinkAnnouncementSection fileId="f1" ip="10.20.0.2" />)
    await userEvent.click(await screen.findByRole('button', { name: /How this is worked out: LLDP and CDP/ }))
    expect(await screen.findByText(/nothing checks it/)).toBeInTheDocument()
  })

  it('shows nothing for a host that announced nothing', async () => {
    let asked = false
    server.use(http.get('*/files/f1/hosts/10.0.0.9/link-announcements', () => { asked = true; return HttpResponse.json([]) }))
    const { container } = render(<LinkAnnouncementSection fileId="f1" ip="10.0.0.9" />)
    await new Promise(r => setTimeout(r, 50))
    expect(asked).toBe(true)
    expect(container).toBeEmptyDOMElement()
  })
})
