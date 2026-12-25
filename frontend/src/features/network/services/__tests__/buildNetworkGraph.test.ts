/**
 * buildNetworkGraph turns conversations into the graph an analyst reads. It is the largest
 * function in the frontend and had no tests, so these cover its observable contracts — node and
 * edge construction, the caps that keep a big capture renderable, and the seeding that makes the
 * node count agree with the analysis summary — rather than every internal branch.
 */
import { describe, expect, it } from 'vitest'

import type { Conversation } from '@/types'
import { buildNetworkGraph, DEFAULT_DIAGRAM_NODES, UNANSWERED_COLLAPSE, UNANSWERED_ID } from '../networkService'

function conversation(src: string, dst: string, overrides: Partial<Conversation> = {}): Conversation {
  return {
    id: `${src}->${dst}`,
    endpoints: [
      { ip: src, port: 1234 },
      { ip: dst, port: 443 },
    ],
    protocol: { name: 'TCP', layer: 'transport' },
    packetCount: 10,
    totalBytes: 1000,
    startTime: 0,
    endTime: 1,
    flowRisks: [],
    customSignatures: [],
    suricataAlerts: [],
    ...overrides,
  } as unknown as Conversation
}

describe('buildNetworkGraph', () => {
  it('creates one node per distinct host and one edge per conversation', () => {
    const result = buildNetworkGraph([conversation('10.0.0.1', '8.8.8.8')])

    expect(result.nodes.map(n => n.id).sort()).toEqual(['10.0.0.1', '8.8.8.8'])
    expect(result.edges).toHaveLength(1)
  })

  it('reuses a node when a host appears in several conversations', () => {
    const result = buildNetworkGraph([
      conversation('10.0.0.1', '8.8.8.8'),
      conversation('10.0.0.1', '1.1.1.1'),
    ])

    // Three hosts, not four: the shared host must be one node or the graph double-counts it.
    expect(result.nodes).toHaveLength(3)
    expect(result.edges).toHaveLength(2)
  })

  it('accumulates traffic onto the shared node rather than overwriting it', () => {
    const result = buildNetworkGraph([
      conversation('10.0.0.1', '8.8.8.8', { packetCount: 10, totalBytes: 1000 }),
      conversation('10.0.0.1', '1.1.1.1', { packetCount: 5, totalBytes: 500 }),
    ])

    const shared = result.nodes.find(n => n.id === '10.0.0.1')!
    // Node size and ranking are driven by these totals, so overwriting would shrink a busy host.
    expect(shared.data.bytesSent).toBe(1500)
  })

  it('caps the conversations it will render', () => {
    const many = Array.from({ length: 10 }, (_, i) => conversation('10.0.0.1', `8.8.8.${i}`))

    const result = buildNetworkGraph(many, undefined, 3)

    // The cap exists so a 100k-conversation capture still renders; without it the browser hangs.
    expect(result.edges).toHaveLength(3)
  })

  it('reports statistics consistent with the graph it built', () => {
    const result = buildNetworkGraph([
      conversation('10.0.0.1', '8.8.8.8', { packetCount: 10 }),
      conversation('10.0.0.2', '1.1.1.1', { packetCount: 5 }),
    ])

    expect(result.stats.totalNodes).toBe(result.nodes.length)
    expect(result.stats.totalEdges).toBe(result.edges.length)
  })

  it('breaks packet counts down by protocol', () => {
    const result = buildNetworkGraph([
      conversation('10.0.0.1', '8.8.8.8', {
        protocol: { name: 'TCP', layer: 'transport' },
        packetCount: 10,
      } as Partial<Conversation>),
      conversation('10.0.0.2', '1.1.1.1', {
        protocol: { name: 'UDP', layer: 'transport' },
        packetCount: 4,
      } as Partial<Conversation>),
    ])

    expect(result.stats.protocolBreakdown).toMatchObject({ TCP: 10, UDP: 4 })
  })

  it('marks an edge as risky when the conversation carries flow risks', () => {
    const result = buildNetworkGraph([
      conversation('10.0.0.1', '8.8.8.8', {
        flowRisks: ['Self-signed certificate'],
      } as Partial<Conversation>),
    ])

    // selectSignificantNodes reads hasRisks to decide visibility, so this flag is what keeps a
    // flagged host on screen when the graph is capped.
    expect(result.edges[0].data.hasRisks).toBe(true)
  })

  it('returns an empty graph for no conversations rather than throwing', () => {
    const result = buildNetworkGraph([])

    expect(result.nodes).toEqual([])
    expect(result.edges).toEqual([])
    expect(result.stats.totalNodes).toBe(0)
  })
})

describe('buildNetworkGraph: an address more than one device held (#918 slice 2)', () => {
  // 10.0.0.50 is a laptop until 11:00, then a phone. Times are wall-clock arrays, as the API sends.
  const boundary = [2026, 11, 10, 11, 0, 0]
  // The API's times are a UTC clock (#1403)
  const before = Date.UTC(2026, 10, 10, 10, 30, 0)
  const after = Date.UTC(2026, 10, 10, 11, 30, 0)
  const reused = [
    {
      ip: '10.0.0.50',
      occupancies: [
        {
          idx: 0, mac: 'f8:bc:12:00:00:01', hostname: 'LAPTOP-ALICE', endsAt: boundary, automatic: false, conversations: 1,
          classification: { deviceType: 'LAPTOP_DESKTOP', confidence: 100, manufacturer: 'Dell Inc.', ttl: 128 },
        },
        {
          idx: 1, mac: '8c:71:f8:00:00:02', hostname: 'Galaxy-S24', startsAt: boundary, automatic: true, conversations: 1,
          classification: { deviceType: 'MOBILE', confidence: 67, manufacturer: 'Samsung Electronics Co.,Ltd', ttl: 64 },
        },
      ],
    },
  ]
  const convs = () => [
    conversation('10.0.0.50', '52.97.1.10', { id: 'laptop-mail', startTime: before }),
    conversation('10.0.0.50', '185.220.101.77', { id: 'phone-beacon', startTime: after }),
  ]
  const addressRow = [{ ip: '10.0.0.50', deviceType: 'LAPTOP_DESKTOP', confidence: 100, hostname: 'LAPTOP-ALICE', mac: 'f8:bc:12:00:00:01' }]

  it('draws one node per device, and puts each conversation on the device that held the address then', () => {
    const g = buildNetworkGraph(convs(), undefined, 500, addressRow as never, 0, undefined, undefined, reused as never)

    const ids = g.nodes.map(n => n.id).sort()
    expect(ids).toEqual(['10.0.0.50@0', '10.0.0.50@1', '185.220.101.77', '52.97.1.10'])
    expect(g.edges.find(e => e.id === 'laptop-mail')!.source).toBe('10.0.0.50@0')
    // The beacon is the phone's, not the laptop's: the whole point of splitting.
    expect(g.edges.find(e => e.id === 'phone-beacon')!.source).toBe('10.0.0.50@1')
  })

  it("gives each device its own name, MAC and classification, not the address's blend", () => {
    const g = buildNetworkGraph(convs(), undefined, 500, addressRow as never, 0, undefined, undefined, reused as never)
    const phone = g.nodes.find(n => n.id === '10.0.0.50@1')!

    expect(phone.label).toBe('Galaxy-S24')
    expect(phone.data.ip).toBe('10.0.0.50')
    expect(phone.data.mac).toBe('8c:71:f8:00:00:02')
    expect(phone.data.deviceType).toBe('MOBILE')
    expect(phone.data.identityLabel).toBe('MOBILE')
    expect(phone.data.ttl).toBe(64)
    expect(phone.data.occupancy).toMatchObject({ idx: 1, of: 2 })
  })

  it('keeps one node keyed by IP for an address one device held', () => {
    const g = buildNetworkGraph(convs(), undefined, 500, addressRow as never, 0, undefined, undefined, [])
    expect(g.nodes.filter(n => n.data.ip === '10.0.0.50').map(n => n.id)).toEqual(['10.0.0.50'])
  })

  it("shows an analyst's label and role on the one device they're on (#918 slice 3)", () => {
    const phoneKey = '10.0.0.50@2026-11-10T11:00:00'
    const withKeys = [
      {
        ...reused[0],
        occupancies: reused[0].occupancies.map(o =>
          o.startsAt ? { ...o, boundaryKey: '2026-11-10T11:00:00' } : o,
        ),
      },
    ]
    const identities = [
      { ip: '10.0.0.50', primaryLabel: 'LAPTOP_DESKTOP', basis: 'MACHINE', confidence: 100, contested: false },
      { ip: phoneKey, primaryLabel: 'IOT', basis: 'HUMAN', confidence: 100, contested: false },
    ]
    const roles = [{ entityType: 'IP', entityKey: phoneKey, roleLabel: 'Visitor phone' }]
    const g = buildNetworkGraph(convs(), undefined, 500, addressRow as never, 0, identities as never, roles as never, withKeys as never)
    const laptop = g.nodes.find(n => n.id === '10.0.0.50@0')!
    const phone = g.nodes.find(n => n.id === '10.0.0.50@1')!

    expect(phone.data.occupancy?.key).toBe(phoneKey)
    expect(laptop.data.occupancy?.key).toBe('10.0.0.50')
    expect(phone.data.identityLabel).toBe('IOT')
    expect(phone.data.identityBasis).toBe('HUMAN')
    expect(phone.data.roleLabel).toBe('Visitor phone')
    expect(laptop.data.identityLabel).toBe('LAPTOP_DESKTOP')
    expect(laptop.data.roleLabel).toBeUndefined()
  })
})

describe('buildNetworkGraph: an address used on two networks that share a range (#462)', () => {
  const hqRouter = '00:1b:21:aa:00:01'
  const brRouter = '00:1b:21:bb:00:01'
  const reused = [{
    ip: '192.168.1.10',
    occupancies: [
      { idx: 0, mac: 'f8:bc:12:10:00:00', hostname: 'HQ-LAPTOP-01', automatic: false, conversations: 1,
        key: '192.168.1.10', network: 'hq.corp.example', networkMacs: [hqRouter, 'f8:bc:12:10:00:00'] },
      { idx: 1, mac: '8c:71:f8:20:00:00', hostname: 'BR-TILL-01', automatic: false, conversations: 1,
        key: '192.168.1.10~server:00:1b:21:bb:00:01', network: 'branch.corp.example', networkMacs: [brRouter, '8c:71:f8:20:00:00'] },
    ],
  }]
  const at = (id: string, mac: string) => conversation('192.168.1.10', '93.184.216.34', {
    id, startTime: 1000,
    endpoints: [{ ip: '192.168.1.10', port: 40000, mac }, { ip: '93.184.216.34', port: 443 }],
  } as never)

  it("puts each conversation on the machine whose network its MAC is on, not by time", () => {
    const g = buildNetworkGraph(
      [at('hq', 'f8:bc:12:10:00:00'), at('branch', '8c:71:f8:20:00:00')],
      undefined, 500, [] as never, 0, undefined, undefined, reused as never)
    expect(g.edges.find(e => e.id === 'hq')!.source).toBe('192.168.1.10@0')
    expect(g.edges.find(e => e.id === 'branch')!.source).toBe('192.168.1.10@1')
    const branch = g.nodes.find(n => n.id === '192.168.1.10@1')!
    expect(branch.label).toBe('BR-TILL-01')
    expect(branch.data.occupancy?.key).toBe('192.168.1.10~server:00:1b:21:bb:00:01')
    // Its name came from its own DHCP lease, so the card can say where the name came from.
    expect(branch.data.hostnameSource).toBe('dhcp')
  })
})

describe('buildNetworkGraph: clients asking for an address from 0.0.0.0', () => {
  const request = (id: string, mac: string, startTime: number) => conversation('0.0.0.0', '255.255.255.255', {
    id, startTime, protocol: { name: 'DHCP', layer: 'application' },
    endpoints: [{ ip: '0.0.0.0', port: 68, mac }, { ip: '255.255.255.255', port: 67 }],
  } as never)
  const from = (id: string, ip: string, mac: string, startTime: number) => conversation(ip, '93.184.216.34', {
    id, startTime, endpoints: [{ ip, port: 40000, mac }, { ip: '93.184.216.34', port: 443 }],
  } as never)

  it('draws a request on the device the answer gave an address to, and an unanswered one on its own MAC', () => {
    const g = buildNetworkGraph([
      request('req-a', 'f8:bc:12:00:00:01', 0),
      from('web-a', '10.0.0.21', 'f8:bc:12:00:00:01', 10),
      request('req-b', '8c:71:f8:00:00:02', 5),
    ])
    expect(g.edges.find(e => e.id === 'req-a')!.source).toBe('10.0.0.21')
    expect(g.edges.find(e => e.id === 'req-b')!.source).toBe('8c:71:f8:00:00:02')
    expect(g.nodes.find(n => n.id === '8c:71:f8:00:00:02')!.data.isL2).toBe(true)
    // No shared placeholder: 0.0.0.0 is not a device.
    expect(g.nodes.some(n => n.id === '0.0.0.0')).toBe(false)
  })

  it('gives each request of a device that moved to the address it got next', () => {
    const mac = 'f8:bc:12:00:00:01'
    const g = buildNetworkGraph([
      request('first', mac, 0),
      from('on-21', '10.0.0.21', mac, 10),
      request('second', mac, 100),
      from('on-33', '10.0.0.33', mac, 110),
    ])
    expect(g.edges.find(e => e.id === 'first')!.source).toBe('10.0.0.21')
    expect(g.edges.find(e => e.id === 'second')!.source).toBe('10.0.0.33')
  })

  it('collapses a flood of unanswered clients into one node', () => {
    const n = UNANSWERED_COLLAPSE + 5
    const flood = Array.from({ length: n }, (_, i) =>
      request(`r${i}`, `02:00:00:00:00:${i.toString(16).padStart(2, '0')}`, i))
    const g = buildNetworkGraph(flood)
    expect(g.nodes.map(x => x.id)).toEqual(expect.arrayContaining([UNANSWERED_ID]))
    expect(g.nodes.filter(x => x.data.isL2)).toHaveLength(1)
    expect(g.nodes.find(x => x.id === UNANSWERED_ID)!.label).toBe(`${n} devices asking for an address`)
  })
})

describe('buildNetworkGraph: how many hosts by default', () => {
  it('draws every host by default, not the old 50', () => {
    const convs = Array.from({ length: 60 }, (_, i) => conversation(`10.0.0.${i + 1}`, '8.8.8.8', { id: `c${i}` }))
    const g = buildNetworkGraph(convs, undefined, 500, undefined, DEFAULT_DIAGRAM_NODES)
    expect(g.nodes).toHaveLength(61)
    expect(g.hiddenNodes ?? 0).toBe(0)
  })

  it('flags an edge with a Suricata alert as risky, unless the alert is only informational (#452)', () => {
    const result = buildNetworkGraph([
      conversation('10.0.0.1', '8.8.8.8', { suricataAlerts: ['ET MALWARE STRRAT CnC Checkin (sid:2030358, sev:1)'] }),
      conversation('10.0.0.2', '8.8.8.8', { suricataAlerts: ['ET POLICY curl User-Agent (sid:2013028, sev:3)'] }),
    ])
    const risky = Object.fromEntries(result.edges.map(e => [e.source, e.data.hasRisks]))
    expect(risky['10.0.0.1']).toBe(true)
    expect(risky['10.0.0.2']).toBe(false)
  })
})
