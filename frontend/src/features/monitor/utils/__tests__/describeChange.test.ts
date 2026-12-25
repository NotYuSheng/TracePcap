import { describe, expect, it } from 'vitest';
import type { ChangeEvent } from '../../types/monitor.types';
import { changeSummary, describeEvent } from '../describeChange';

const event = (e: Partial<ChangeEvent>): ChangeEvent => ({
  id: 'e1',
  networkId: 'n1',
  fromSnapshotId: 's1',
  toSnapshotId: 's2',
  changeType: 'OS_CHANGED',
  entityType: 'DEVICE',
  entityKey: 'k',
  oldValue: null,
  newValue: null,
  severity: 'WARNING',
  detectedAt: '2026-01-01T00:00:00Z',
  reviewed: false,
  notes: null,
  ...e,
});

describe('infrastructure changes (#1463)', () => {
  it('describes a new spanning-tree root with the old and new bridge', () => {
    const text = describeEvent(
      event({
        changeType: 'STP_ROOT_CHANGED',
        entityType: 'INFRASTRUCTURE',
        entityKey: 'VLAN 10',
        oldValue: { root: '4096/0/00:1a:2b:00:00:01' },
        newValue: { root: '0/0/de:ad:be:ef:00:01' },
      })
    );
    expect(text).toContain('Spanning-tree root changed on VLAN 10');
    expect(text).toContain('was 4096/0/00:1a:2b:00:00:01, now 0/0/de:ad:be:ef:00:01');
  });

  it('names no VLAN for a spanning tree that is not per-VLAN', () => {
    const text = describeEvent(
      event({
        changeType: 'STP_ROOT_CHANGED',
        entityType: 'INFRASTRUCTURE',
        entityKey: 'spanning tree',
        oldValue: { root: 'a' },
        newValue: { root: 'b' },
      })
    );
    expect(text.startsWith('Spanning-tree root changed: was a, now b')).toBe(true);
  });

  it('describes a new router with its protocol and router ID', () => {
    const text = describeEvent(
      event({
        changeType: 'NEW_ROUTER',
        entityType: 'INFRASTRUCTURE',
        entityKey: '10.0.0.66',
        newValue: { protocol: 'OSPF', ip: '10.0.0.66', routerId: '6.6.6.6' },
      })
    );
    expect(text).toBe(
      "New router: 10.0.0.66 sends OSPF hellos as router 6.6.6.6, and the previous capture's hellos didn't include it"
    );
  });

  it('counts them in the summary', () => {
    expect(
      changeSummary([
        event({ changeType: 'NEW_ROUTER', entityType: 'INFRASTRUCTURE' }),
        event({ changeType: 'NEW_ROUTER', entityType: 'INFRASTRUCTURE' }),
        event({ changeType: 'STP_ROOT_CHANGED', entityType: 'INFRASTRUCTURE' }),
      ])
    ).toBe('2 new routers · 1 spanning-tree root change');
  });
});

describe('new artifacts (#1536)', () => {
  const art = (v: Record<string, unknown>, severity: ChangeEvent['severity'] = 'WARNING') =>
    event({ changeType: 'ARTIFACT_NEW', entityType: 'ARTIFACT', newValue: v, severity });

  it('says what each flagged artifact is and why', () => {
    expect(
      describeEvent(
        art(
          {
            kind: 'file',
            label: 'invoice.exe',
            reason: 'malicious',
            detail: 'ClamAV: Win.Trojan.X',
          },
          'CRITICAL'
        )
      )
    ).toBe('Malicious file new to the network: invoice.exe (ClamAV: Win.Trojan.X)');
    expect(
      describeEvent(
        art(
          { kind: 'credential', label: 'FTP ben on 10.0.0.21:21', reason: 'accepted' },
          'CRITICAL'
        )
      )
    ).toBe('A login that worked, sent in the clear: FTP ben on 10.0.0.21:21');
    expect(
      describeEvent(
        art({
          kind: 'dns-name',
          label: 'xq7k.bad',
          reason: 'unanswered',
          responseCodes: ['NXDOMAIN'],
        })
      )
    ).toBe('A name nobody answered, new to the network: xq7k.bad (NXDOMAIN)');
    expect(
      describeEvent(
        art({
          kind: 'certificate',
          label: 'CN=a.example',
          reason: 'changed',
          server: '93.184.216.34',
          issuer: 'CN=Evil Proxy CA',
          previousSubject: 'CN=a.example',
        })
      )
    ).toBe(
      'Server 93.184.216.34 presented a new certificate: CN=a.example, issued by CN=Evil Proxy CA (it showed CN=a.example before)'
    );
    expect(
      describeEvent(
        art({
          kind: 'web-request',
          label: 'POST /admin/login on 10.0.0.80',
          reason: 'erroring',
          requests: 9,
          errors: 9,
        })
      )
    ).toBe(
      'A web path new to the network that mostly fails: POST /admin/login on 10.0.0.80 (9 of 9 requests failed)'
    );
  });

  it('a roll-up says how many and shows a few', () => {
    const roll = event({
      changeType: 'ARTIFACTS_NEW',
      entityType: 'ARTIFACT',
      severity: 'INFO',
      newValue: {
        kind: 'websites',
        count: 14,
        noun: 'websites',
        examples: ['b.example', 'c.example'],
      },
    });
    expect(describeEvent(roll)).toBe('14 new websites: b.example, c.example, …');
  });

  it('the summary counts a roll-up as the artifacts it stands for', () => {
    expect(
      changeSummary([
        event({
          changeType: 'ARTIFACTS_NEW',
          entityType: 'ARTIFACT',
          severity: 'INFO',
          newValue: { kind: 'websites', count: 14 },
        }),
        art({ kind: 'file', reason: 'malicious' }, 'CRITICAL'),
      ])
    ).toBe('14 new websites · 1 malicious file');
  });
});

describe('device names on address-keyed changes (#648)', () => {
  it('names the device behind an address', () => {
    const text = describeEvent(
      event({
        changeType: 'IP_MAC_DRIFT',
        entityType: 'IP_MAC_BINDING',
        entityKey: '10.0.0.23',
        deviceName: 'LAPTOP-ALICE',
        oldValue: { ip: '10.0.0.23', mac: 'aa:bb:cc:00:00:01' },
        newValue: { ip: '10.0.0.23', mac: 'aa:bb:cc:00:00:02' },
      })
    );
    expect(text).toContain('Potential ARP spoof: LAPTOP-ALICE (10.0.0.23)');
  });

  it('leads a new device with its name and keeps the MAC beside it', () => {
    const text = describeEvent(
      event({
        changeType: 'MAC_ADDED',
        entityKey: 'aa:bb:cc:00:00:01',
        deviceName: 'Galaxy-S24',
        newValue: { ip: '10.0.0.40', manufacturer: 'Samsung' },
      })
    );
    expect(text).toBe('New device: Galaxy-S24 (aa:bb:cc:00:00:01, Samsung) at 10.0.0.40');
  });

  it('reads as before when the device has no name', () => {
    const text = describeEvent(
      event({
        changeType: 'MAC_ADDED',
        entityKey: 'aa:bb:cc:00:00:01',
        newValue: { manufacturer: 'Samsung' },
      })
    );
    expect(text).toBe('New device: aa:bb:cc:00:00:01 (Samsung)');
  });
});

describe('organisation kind on ISP changes (#295)', () => {
  it('names the kind of a new ASN, and nothing when it is unknown', () => {
    expect(
      describeEvent(
        event({
          changeType: 'ASN_CHANGE',
          entityType: 'ISP',
          newValue: { asn: 'AS14061', org: 'DigitalOcean, LLC', orgKind: 'HOSTING', country: 'US' },
        })
      )
    ).toBe('New ISP/ASN seen: AS14061 — DigitalOcean, LLC [Hosting] (US)');
    expect(
      describeEvent(
        event({
          changeType: 'ASN_CHANGE',
          entityType: 'ISP',
          newValue: { asn: 'AS1', org: 'Acme', orgKind: '', country: '' },
        })
      )
    ).toBe('New ISP/ASN seen: AS1 — Acme');
  });

  it('names the kind on each side of a gateway change', () => {
    expect(
      describeEvent(
        event({
          changeType: 'GATEWAY_CHANGE',
          entityType: 'ISP',
          oldValue: { ip: '203.0.113.1', org: 'Singtel', orgKind: 'ISP' },
          newValue: { ip: '198.51.100.1', org: 'Mullvad VPN AB', orgKind: 'VPN' },
        })
      )
    ).toBe('Gateway changed: 203.0.113.1 (Singtel [ISP]) → 198.51.100.1 (Mullvad VPN AB [VPN])');
  });
});
