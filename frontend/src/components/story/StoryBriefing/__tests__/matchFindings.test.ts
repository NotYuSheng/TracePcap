import { describe, expect, it } from 'vitest';
import type { Finding, NarrativeSection } from '@/types';
import { matchFindings } from '../matchFindings';

const section = (title: string, content: string, hosts: string[] = [], type: NarrativeSection['type'] = 'detail'): NarrativeSection => ({
  title,
  content,
  type,
  relatedData: { hosts },
});

const finding = (type: Finding['type'], title: string, affectedIps: string[] = []): Finding => ({
  type,
  severity: 'LOW',
  title,
  summary: '',
  metrics: {},
  affectedIps,
});

describe('matchFindings', () => {
  it('gives each finding to the one part that talks about it most, the title counting most', () => {
    const summary = section('Summary', 'Long sessions, port 54270 and slow DoS flags.', [], 'summary');
    const sessions = section('Long sessions are keep-alives', 'They idle.');
    const scale = section('Scale and risk flags', 'nDPI flagged possible slow dos on 148 flows; long session counts too.');
    const ports = section('Ports', 'Port 54270 is a stray probe.');
    const m = matchFindings([summary, sessions, scale, ports], [
      finding('LONG_SESSION', 'Long Session: a → b'),
      finding('NDPI_RISK', 'nDPI Risk: possible slow dos'),
      finding('PORT_PROTOCOL_MISMATCH', 'Port Mismatch: HTTP on port 54270'),
      finding('TLS_ANOMALY', 'Self-signed certificate'),
    ]);
    expect(m.get(summary)).toBeUndefined();
    expect(m.get(sessions)?.map(f => f.type)).toEqual(['LONG_SESSION']);
    expect(m.get(scale)?.map(f => f.type)).toEqual(['NDPI_RISK']);
    expect(m.get(ports)?.map(f => f.type)).toEqual(['PORT_PROTOCOL_MISMATCH']);
    // No part talks about TLS: it stays only in the full list.
    expect([...m.values()].flat().some(f => f.type === 'TLS_ANOMALY')).toBe(false);
  });

  it('skips a part that names other hosts', () => {
    const other = section('Long sessions on the NAS', 'Long sessions.', ['10.0.0.7']);
    const right = section('Background', 'One long session from the camera.', ['10.0.0.9']);
    const m = matchFindings([other, right], [finding('LONG_SESSION', 'Long Session', ['10.0.0.9', '8.8.8.8'])]);
    expect(m.get(other)).toBeUndefined();
    expect(m.get(right)).toHaveLength(1);
  });

  it('matches whole words, plurals included, and a rule by its name without its scope', () => {
    const alternatives = section('Alternatives ruled out', 'Scaled-down tests were ruled out.');
    const tor = section('Traffic to a Tor exit', 'Two hosts reached it.');
    const m = matchFindings([alternatives, tor], [
      finding('DETECTION_RULE', 'Detection rule: Tor exit [capture]'),
      finding('VOLUME', 'Top Talker: 10.0.0.9'),
    ]);
    expect(m.get(alternatives)).toBeUndefined();
    expect(m.get(tor)?.map(f => f.type)).toEqual(['DETECTION_RULE']);
  });
});
