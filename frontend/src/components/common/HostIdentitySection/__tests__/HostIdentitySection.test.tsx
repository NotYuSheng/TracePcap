import { render, screen } from '@testing-library/react'
import { http, HttpResponse } from 'msw'
import { describe, expect, it } from 'vitest'
import { server } from '@/test/msw'
import { HostIdentitySection } from '../HostIdentitySection'

const base = {
  ip: '10.0.0.70', primaryLabel: 'SERVER', basis: 'MACHINE', confidence: 40, contested: false,
  candidates: [], serviceRoles: [], ndpiApps: [], initiatedConversations: 1, answeredConversations: 0,
  conversationCount: 1, peerCount: 1,
}

function serve(evidence: Record<string, unknown>) {
  server.use(
    http.get('*/files/f1/hosts/:ip/identity', () => HttpResponse.json({ ...base, ...evidence })),
    http.get('*/custom-private-ranges', () => HttpResponse.json([])),
    http.get('*/files/f1/hosts/:ip/occupancies', () =>
      HttpResponse.json({
        ip: '10.0.0.70', overlapping: false, virtualAddress: false, decisions: [], suggestions: [],
        canEdit: true, occupancies: [{ idx: 0, automatic: false, conversations: 1 }],
      })
    )
  )
}

describe('HostIdentitySection identity checks (#918)', () => {
  it('warns that the host may be more than one machine, with every TTL', async () => {
    serve({
      ttls: [64, 128],
      identityWarning: 'Possibly more than one machine: TTLs from different operating-system families.',
    })
    render(<HostIdentitySection fileId="f1" ip="10.0.0.70" />)
    const warning = await screen.findByTestId('host-identity-warning')
    expect(warning).toHaveTextContent('Possibly more than one machine')
    expect(warning).toHaveTextContent('TTLs seen: 64, 128')
  })

  it("says a failover pair's virtual address isn't a machine", async () => {
    serve({ ip: '10.0.0.254', primaryLabel: 'VIRTUAL_ADDRESS', addressKind: 'VIRTUAL_FAILOVER' })
    render(<HostIdentitySection fileId="f1" ip="10.0.0.254" />)
    expect(await screen.findByTestId('host-virtual-address')).toHaveTextContent('shared virtual address')
    expect(screen.queryByTestId('host-identity-warning')).not.toBeInTheDocument()
  })

  it('says when Re-apply changed the device type, and from what (#925)', async () => {
    serve({ reclassified: { at: '2026-11-11T10:00:00', from: 'IOT', by: 'alice', rules: 'rtsp' } })
    render(<HostIdentitySection fileId="f1" ip="10.0.0.70" />)
    const note = await screen.findByTestId('host-reclassified')
    expect(note).toHaveTextContent('Device type changed by Re-apply')
    expect(note).toHaveTextContent('(alice): it was IoT Device, until rule rtsp changed its vote')
  })

  it('shows its OS guess from its handshakes, and a tool when its SYNs look like one (#1487)', async () => {
    serve({
      osGuesses: [
        { ip: '10.0.0.70', side: 'REQUEST', name: 'Windows', flavor: '10 or 11', osClass: 'win', generic: false,
          source: 'tracepcap', confidence: 80, fuzzy: false, signature: '4:128:0:1460:64240,8:mss,nop,ws,nop,nop,sok:df,id+:0',
          matched: '*:128:0:*:64240,8:mss,nop,ws,nop,nop,sok:df,id+:0', packets: 12 },
        { ip: '10.0.0.70', side: 'REQUEST', name: 'NMap', flavor: 'SYN scan', osClass: '!', generic: false,
          source: 'p0f', confidence: 65, fuzzy: false, signature: null, matched: null, packets: 300 },
      ],
    })
    server.use(http.get('*/files/f1/adjudications/host-os/*', () => HttpResponse.json(null, { status: 404 })))
    render(<HostIdentitySection fileId="f1" ip="10.0.0.70" />)
    expect(await screen.findByText('Operating system')).toBeInTheDocument()
    expect((await screen.findAllByText('Windows 10 or 11')).length).toBeGreaterThan(0)
    expect(screen.getByTestId('host-os-tool')).toHaveTextContent('NMap SYN scan')
  })
})
